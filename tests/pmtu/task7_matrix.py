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
claims nothing about any network.

Identity. A run and an offline `--evaluate` both resolve the candidate and
its tree in `--repo`, and require the running harness files and the
selected `--scenarios` bytes to be the candidate's committed blobs
(`verify_identity`). The run records that identity, the candidate tree,
the manifest digest, and the digest of every raw input a verdict is
derived from (`INPUT_FILES`): the lab observations, the probe answers and
the named-test log. It also records how each producer ended: the probe's
exit, and the named-test build, listing, selection and exit. A producer
that did not end normally leaves its rows INCOMPLETE, whatever it printed
(`completion_errors`). The named-test producer's stdout (libtest's report,
`named-tests.log`) and stderr (`named-tests.stderr.log`) are separate bound
files. Results come only from the report's result list -- between
libtest's heading and the end of that list, with its summary as the last
line -- judged as one set before any becomes a verdict: one row per
selected name, none for any other test, and a heading, summary and exit
that agree with them. Text before the heading, failure sections and
captured output, anything after the summary, and stderr are diagnostics,
never results; a duplicate, contradictory, unselected or missing row, or a
report out of that shape, leaves the producer INCOMPLETE.

An offline `--evaluate` repeats the identity check against the same
repository, requires the run's recorded identity to equal it entry by
entry, re-reads the raw inputs only if they are the bytes the run bound,
recomputes every row from them and requires the recorded verdict to be
exactly that. It then requires the run's own completed cleanup record
(final-cleanup.json): a schema-1 record bound to these results by hash,
identical before and after snapshots, and terminal exits that are JSON
integers consistent with the verdict (`cleanup_record_errors`). Anything
else is INCOMPLETE (3) and claims no qualification; a measured failure that
the record shows as that same failed run stays 1.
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
# The selected --scenarios file is bound to this committed path.
CANDIDATE_MANIFEST = "tests/pmtu/task7_scenarios.json"
IDENTITY_ENTRIES = IDENTITY_FILES + ("manifest",)
IDENTITY_FIELDS = ("running_sha256", "candidate_sha256")
# The raw inputs a verdict is derived from, relative to the evidence
# directory; each is bound to the run by its digest in results.json.
# libtest's stdout (its report: the verdict-bearing stream) and its stderr
# (diagnostics only) are kept apart, and both are bound.
NAMED_STDOUT = "named-tests.log"
NAMED_STDERR = "named-tests.stderr.log"
INPUT_FILES = ("lab-observations.json", "probe/answers.json", NAMED_STDOUT, NAMED_STDERR)
# Every named Rust test the stage requires; a manifest may not drop one.
REQUIRED_NAMED = (
    "device::integration_tests::pmtu::task7_l_blocked_icmp_no_responder_unknown_delivery",
    "device::pmtu_tests::device_hints_admitted_overflow_status",
    "device::pmtu_tests::device_hints_canceled_keepalive_never_recorded",
    "device::pmtu_tests::device_hints_entry_fault_no_accounting",
    "device::pmtu_tests::device_hints_errqueue_record_to_report",
    "device::pmtu_tests::device_hints_ipv6_unqualified_family_until_q_l3",
    "device::pmtu_tests::device_hints_ordinary_core_path",
    "device::pmtu_tests::device_hints_post_overflow_x1",
    "device::pmtu_tests::device_hints_post_overflow_x1_keeps_live_old_triple",
    "device::pmtu_tests::device_hints_quote_measured_from_udp_payload",
    "device::pmtu_tests::device_hints_records_padded_completing_keepalive",
    "device::pmtu_tests::device_hints_records_padded_timer_keepalive",
    "device::pmtu_tests::device_hints_rejected_never_reaches_controller",
    "device::pmtu_tests::device_hints_ring_records_send_time_w_and_window",
    "device::pmtu_tests::device_hints_ring_skips_handshake_cookie_junk",
    "device::pmtu_tests::device_hints_stopped_d1",
    "device::pmtu_tests::device_hints_window_only_for_framed_transport",
    "device::pmtu_tests::device_hints_x1_retry_present_and_m0",
    "device::pmtu_tests::pmtu_hints_all_off_unchanged",
    "device::pmtu_tests::pmtu_hints_disable_drains_without_effect",
    "device::pmtu_tests::pmtu_hints_mixed_peers_independent",
    "device::pmtu_tests::pmtu_hints_new_peer_socket_has_option",
    "device::pmtu_tests::pmtu_hints_opt_in_pending_until_connected_socket",
    "device::pmtu_tests::pmtu_hints_option_read_back",
    "device::pmtu_tests::pmtu_hints_preempted_send_is_terminal_refused",
    "device::pmtu_tests::pmtu_hints_shared_socket_never_set",
    "device::pmtu_tests::pmtu_hints_socket_replacement",
    "device::pmtu_tests::pmtu_kernel_cached_pmtu_diagnostic_only",
    "device::pmtu_tests::task7_l_below_min_observation_only",
    "device::pmtu_tests::task7_l_flow_only_schedules_once",
    "device::pmtu_tests::task7_l_hints_never_confirm",
    "device::pmtu_tests::task7_l_matched_black_hole_recovers",
    "device::pmtu_tests::task7_l_matched_candidate_bound",
    "device::pmtu_tests::task7_l_sent_candidate_allows_due_pull_without_new_request",
    "device::pmtu_tests::task7_l_shaped_prefix_short_quote_flow_only",
)
CLEANUP_RECORD = "final-cleanup.json"
CLEANUP_FIELDS = {"schema", "completed", "host_state", "matrix_exit", "harness_exit",
                  "results_sha256", "before_sha256", "after_sha256"}
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
# libtest's closing line for one run of the selected names.
TEST_SUMMARY = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; "
                          r"(\d+) ignored; (\d+) measured; (\d+) filtered out", re.M)
# One line of libtest's report: a result row (an ignored row may carry a
# reason), and the heading that opens the run.
RESULT_ROW = re.compile(r"test (\S+) \.\.\. (ok|FAILED|ignored(?:, .*)?)")
RUN_HEADING = re.compile(r"running (\d+) tests?")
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
    else:
        for n in REQUIRED_NAMED:
            if n not in names:
                errors.append("required named test %s is missing" % n)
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


def evaluate(manifest, observations, probe, named, incomplete=None):
    """Every cell's status, the question rows, the named-test rows and the
    overall exit (0/1/3). `incomplete` ({"probe"|"named": reason}, from
    `completion_errors`) names a producer that did not end normally: its
    output counts as not recorded, whatever it printed."""
    incomplete = incomplete or {}
    if incomplete.get("probe") or not isinstance(probe, dict):
        probe = None
    if incomplete.get("named") or not isinstance(named, dict):
        named = None
    if not isinstance(observations, dict):
        observations = None
    cells = {}
    for c in manifest["cells"]:
        if c["method"] == "fault_injected_and_real_kernel_probe":
            obs = {"named": named or {}, "probe": probe or {}}
            if not named or not probe:
                obs = {"incomplete": "named tests or probe answers not recorded"}
        else:
            obs = (observations or {}).get(c["id"])
        if obs is not None and not isinstance(obs, dict):
            obs = {"incomplete": "the recorded observation is not a record"}
        st, why = evaluate_cell(c, obs)
        cells[c["id"]] = {"status": st, "details": why, "method": c["method"]}
    questions = {}
    for q in manifest["probe"]["questions"]:
        answer = (probe or {}).get(q)
        st = answer.get("status") if isinstance(answer, dict) else None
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


# ---------------------------------------------------------------- identity


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def git(repo, *args):
    return subprocess.run(["git", "-c", "safe.directory=*", "-C", repo] + list(args),
                          capture_output=True, check=True).stdout


def _kind(value, absent="absent", present=True):
    """A short description of a recorded value for a refusal reason."""
    if not present:
        return absent
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "the boolean %s" % ("true" if value else "false")
    if isinstance(value, str):
        return "the string %s" % json.dumps(value[:80])
    if isinstance(value, (int, float)):
        return "the number %r" % value
    if isinstance(value, dict):
        return "a mapping" if value else "an empty mapping"
    if isinstance(value, list):
        return "a list" if value else "an empty list"
    return "a %s" % type(value).__name__


def _same_json(a, b):
    """Whether two JSON values are equal; true is never 1, nor 1.0 an integer."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same_json(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same_json(x, y) for x, y in zip(a, b))
    return a == b


def _is_int(value):
    return type(value) is int


def resolve_candidate(repo, candidate):
    """(tree, None) when `repo` holds the full commit id `candidate`, else
    (None, why). Nothing else names the candidate: not the evidence, not a
    path."""
    if not isinstance(candidate, str) or not FULL_SHA.match(candidate):
        return None, "the candidate %s is not a full commit id" % _kind(candidate)
    if not isinstance(repo, str) or not os.path.isdir(repo):
        return None, "the repository %s does not exist" % _kind(repo)
    try:
        commit = git(repo, "rev-parse", "--verify", "--quiet",
                     candidate + "^{commit}").decode().strip()
        tree = git(repo, "rev-parse", "--verify", "--quiet",
                   candidate + "^{tree}").decode().strip()
    except OSError as e:
        return None, "git cannot be launched on %s: %s" % (repo, e)
    except subprocess.CalledProcessError:
        return None, "the repository %s does not hold commit %s" % (repo, candidate)
    if commit != candidate or not FULL_SHA.match(tree):
        return None, "the repository %s resolves %s to %r / %r" % (repo, candidate, commit, tree)
    return tree, None


def candidate_blob(repo, candidate, rel):
    """The committed bytes of `rel` in `candidate`, or None."""
    try:
        return git(repo, "cat-file", "blob", "%s:%s" % (candidate, rel))
    except (OSError, subprocess.CalledProcessError):
        return None


def verify_identity(here, scenarios, repo, candidate):
    """(identity, errors): each running harness file in `here` and the
    selected manifest `scenarios`, against the candidate's committed bytes
    read from `repo`. A missing or unequal entry is an error."""
    ident, errors = {}, []
    pairs = [(n, os.path.join(here, n), "tests/pmtu/" + n) for n in IDENTITY_FILES]
    pairs.append(("manifest", os.path.abspath(scenarios), CANDIDATE_MANIFEST))
    for name, running, rel in pairs:
        try:
            mine = sha256_file(running)
        except OSError:
            mine = None
        blob = candidate_blob(repo, candidate, rel)
        theirs = hashlib.sha256(blob).hexdigest() if blob is not None else None
        ident[name] = {"running_path": running, "running_sha256": mine,
                       "candidate_path": rel, "candidate_sha256": theirs}
        if mine is None:
            errors.append("%s: the running file %s cannot be read" % (name, running))
        elif theirs is None:
            errors.append("%s: %s is absent from candidate %s" % (name, rel, candidate))
        elif mine != theirs:
            errors.append("%s: %s (sha256 %s) is not the candidate's %s (sha256 %s)"
                          % (name, running, mine, rel, theirs))
    return ident, errors


def recorded_identity_errors(meta, live, candidate):
    """Why the run's recorded identity is not exactly the one `live` (from
    `verify_identity` now) shows for `candidate`; empty if it is."""
    errors = []
    if meta.get("identity_verified") is not True:
        errors.append("the run recorded no verified identity (identity_verified is %s)"
                      % _kind(meta.get("identity_verified"), "absent",
                              "identity_verified" in meta))
    if meta.get("identity_candidate") != candidate:
        errors.append("the recorded identity is for candidate %s"
                      % _kind(meta.get("identity_candidate"), "absent",
                              "identity_candidate" in meta))
    rec = meta.get("identity")
    if not isinstance(rec, dict):
        return errors + ["the run recorded no identity mapping (identity is %s)"
                         % _kind(rec, "absent", "identity" in meta)]
    for name in sorted(set(rec) - set(IDENTITY_ENTRIES)):
        errors.append("%s: not an identity entry of this stage" % name)
    for name in IDENTITY_ENTRIES:
        want = live[name]["candidate_sha256"]
        got = rec.get(name)
        if not isinstance(got, dict):
            errors.append("%s: the run recorded no identity entry (%s)"
                          % (name, _kind(got, "absent", name in rec)))
            continue
        for field in IDENTITY_FIELDS:
            value = got.get(field)
            if not isinstance(value, str) or not SHA256_HEX.match(value):
                errors.append("%s: the recorded %s is %s, not a sha256"
                              % (name, field, _kind(value, "absent", field in got)))
            elif value != want:
                errors.append("%s: the run recorded %s %s, the candidate holds %s"
                              % (name, field, value, want or "(no blob)"))
    return errors


# ---------------------------------------------------------------- producers


def libtest_report(text):
    """(report, why): the structure of libtest's own report in `text`, the
    stdout of one `--exact --test-threads=1` run, else (None, why).

    libtest writes blank lines, its heading `running N tests`, then the
    result list -- one result row per line, in run order, ended by the
    first blank line -- then, only when a test failed, its failure sections,
    and last its summary line. Between the list and the summary a passing
    report holds nothing but blank separators. A failing report holds
    exactly libtest's failure sections there: they open with `failures:`
    and close with libtest's own `failures:` list naming, sorted, exactly
    the failed rows; the captured output between those is diagnostics and
    is not read. Only rows inside the result list are results; text before
    the heading, anything after the summary, or anything else between the
    list and the summary (a second report, an earlier summary, a stray
    row) means this is not one complete report.
    report = {"heading": N, "rows": [(name, verdict)],
    "summary": (word, passed, failed, ignored, measured, filtered)}."""
    if text is None:
        return None, "the named-test stdout cannot be read"
    lines = text.split("\n")
    i = 0
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i == len(lines):
        return None, "the named-test stdout is empty"
    head = RUN_HEADING.fullmatch(lines[i])
    if not head:
        return None, "the named-test stdout does not open with libtest's heading (it opens %s)" % (
            json.dumps(lines[i][:160]))
    rows = []
    i += 1
    while i < len(lines) and lines[i] != "":
        m = RESULT_ROW.fullmatch(lines[i])
        if not m:
            return None, "line %d of libtest's result list is not a result row: %s" % (
                len(rows) + 1, json.dumps(lines[i][:160]))
        rows.append((m.group(1), {"ok": "passed", "FAILED": "failed"}.get(m.group(2),
                                                                         "ignored")))
        i += 1
    last = len(lines) - 1
    while last >= 0 and not lines[last].strip():
        last -= 1
    summary = TEST_SUMMARY.match(lines[last]) if last >= i else None
    if summary is None:
        return None, ("the named-test stdout does not end with libtest's summary after its "
                      "result list (its last line is %s)" % json.dumps(lines[last][:160]))
    word, *counts = summary.groups()
    between = [(n, lines[n]) for n in range(i, last) if lines[n].strip()]
    failed = sorted(name for name, verdict in rows if verdict == "failed")
    if word == "ok" or not failed:
        if between:
            n, line = between[0]
            return None, ("between libtest's result list and its summary a passing report "
                          "holds only blank lines, but line %d is %s"
                          % (n + 1, json.dumps(line[:160])))
    else:
        why = _failure_sections_error(lines, i, last, between, failed)
        if why:
            return None, why
    return {"heading": int(head.group(1)), "rows": rows,
            "summary": (word,) + tuple(int(c) for c in counts)}, None


def _failure_sections_error(lines, start, summary_at, between, failed):
    """Why lines[start:summary_at] are not libtest's failure sections for
    the `failed` rows (None when they are): `failures:` first, then the
    captured output (not read), and last libtest's closing `failures:` list
    -- one `    name` line per failed row, sorted -- before blank lines."""
    if not between or between[0][1] != "failures:":
        n, line = between[0] if between else (summary_at, lines[summary_at])
        return ("a failing report's failure sections must open with 'failures:', but line %d "
                "is %s" % (n + 1, json.dumps(line[:160])))
    n = summary_at - 1
    while n >= start and not lines[n].strip():
        n -= 1
    listed = []
    while n >= start and lines[n].startswith("    "):
        listed.append(lines[n][4:])
        n -= 1
    listed.reverse()
    if n < start or lines[n] != "failures:" or n == between[0][0]:
        return ("a failing report must close its failure sections with libtest's own "
                "'failures:' list before the summary (line %d is %s)"
                % (n + 1, json.dumps(lines[n][:160]) if n >= start else "missing"))
    if listed != failed:
        return ("libtest's closing failures list names %s, not the failed rows %s"
                % (", ".join(listed) or "nothing", ", ".join(failed)))
    return None


def named_result_rows(text):
    """The rows of libtest's result list in `text`, in order:
    [(name, passed|failed|ignored)]; [] when `text` is not one report."""
    report, _ = libtest_report(text)
    return report["rows"] if report else []


def _results_by_name(rows):
    by = {}
    for name, verdict in rows:
        by.setdefault(name, []).append(verdict)
    return by


def named_row_errors(rows, names):
    """Why the result list `rows`, taken as one set, is not exactly one row
    per selected name and nothing else ([] when it is). Each reason names
    its test; the reasons do not depend on the rows' order."""
    selected = set(names)
    by = _results_by_name(rows)
    errors = []
    for name in sorted(by):
        got = ", ".join(sorted(by[name]))
        if name not in selected:
            errors.append("%s is not a selected test, yet the result list has a result for it "
                          "(%s)" % (name, got))
        elif len(by[name]) != 1:
            errors.append("%s has %d result rows (%s), not one" % (name, len(by[name]), got))
    missing = [n for n in names if n not in by]
    if missing:
        errors.append("%d selected tests have no row in libtest's result list: %s"
                      % (len(missing), ", ".join(missing[:3]) + (", ..." if len(missing) > 3
                                                                   else "")))
    return errors


def parse_named(text, names):
    """{name: passed|failed|ignored} for each of `names` with exactly one
    row in libtest's result list. Whether the list is this run's exact
    inventory is `named_completion`'s rule; a name with several rows has no
    verdict, and text outside the list gives none."""
    return {n: v[0] for n, v in _results_by_name(named_result_rows(text)).items()
            if n in names and len(v) == 1}


def named_completion(info, names, text):
    """Why the named-test run did not complete as one normal libtest run of
    exactly `names` (None when it did): the build and the listing ended 0,
    every name is listed; its stdout is one libtest report
    (`libtest_report`) whose result list, as one set, holds exactly one row
    per selected name and none for anything else; its heading and closing
    summary agree with that list and with the listing; and the exit is 0
    for all passed or 101 for a measured failure. A child that printed rows
    and then aborted does not qualify, and no result is taken from outside
    the result list (failure sections, captured output, stderr)."""
    if not isinstance(info, dict):
        return "no named-test run is recorded"
    if "error" in info:
        return "the named-test build failed: %s" % info["error"]
    for field in ("build_exit", "list_exit", "listed", "selected", "exit"):
        if not _is_int(info.get(field)):
            return "the named-test %s is %s, not an integer" % (
                field, _kind(info.get(field), "absent", field in info))
    if info["build_exit"] != 0 or info["list_exit"] != 0:
        return "the named-test build or listing ended %d / %d" % (info["build_exit"],
                                                                  info["list_exit"])
    if info.get("absent") != []:
        return "named tests absent from the candidate: %s" % _kind(info.get("absent"))
    if info["listed"] < len(names):
        return "the candidate lists %d tests, fewer than the %d named" % (info["listed"],
                                                                          len(names))
    report, why = libtest_report(text)
    if why:
        return why
    bad = named_row_errors(report["rows"], names)
    if bad:
        return "libtest's result list is not one row per selected test: " + "; ".join(bad)
    rows = parse_named(text, set(names))
    if info["selected"] != len(names):
        return "the run recorded %d selected tests, not the %d named" % (info["selected"],
                                                                         len(names))
    passed = sum(1 for v in rows.values() if v == "passed")
    failed = sum(1 for v in rows.values() if v == "failed")
    if passed + failed != len(names):
        return "named tests were not run (ignored): %s" % ", ".join(
            sorted(n for n, v in rows.items() if v == "ignored"))
    if report["heading"] != len(names):
        return "libtest's heading announces %d tests, not the %d named" % (report["heading"],
                                                                           len(names))
    word, s_passed, s_failed, s_ignored, s_measured, s_filtered = report["summary"]
    if (s_passed, s_failed, s_ignored, s_measured) != (passed, failed, 0, 0):
        return ("the libtest summary (%s passed, %s failed, %s ignored, %s measured) is not "
                "the rows'" % (s_passed, s_failed, s_ignored, s_measured))
    if s_filtered != info["listed"] - len(names):
        return "the libtest summary filtered out %s tests, not the %d listed less the %d named" % (
            s_filtered, info["listed"], len(names))
    expected = ("ok", 0) if failed == 0 else ("FAILED", 101)
    if (word, info["exit"]) != expected:
        return "the named-test run ended %s / exit %d, not %s / exit %d" % (
            word, info["exit"], expected[0], expected[1])
    return None


def completion_errors(meta, manifest, named_text):
    """{"probe"|"named": reason} for each producer that did not end
    normally, from the run's recorded facts and its bound named-test stdout;
    the producer's stderr must have been recorded and bound as well."""
    out = {}
    pe = meta.get("probe_exit")
    if not _is_int(pe) or pe != 0:
        out["probe"] = "the probe did not end normally (exit %s)" % _kind(
            pe, "absent", "probe_exit" in meta)
    why = named_completion(meta.get("named_tests"), manifest["named_tests"]["names"],
                           named_text)
    inputs = meta.get("inputs")
    if not why and not (isinstance(inputs, dict) and isinstance(inputs.get(NAMED_STDERR), str)):
        why = "the named-test stderr (%s) was not recorded with the run" % NAMED_STDERR
    if why:
        out["named"] = why
    return out


def run_named(src, target, features, names, log, err_log):
    """Build the candidate's test binary and run exactly `names`
    (`run_named_binary`); the info says how each step ended."""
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
    info = {"build_exit": build.returncode, "fresh": fresh}
    if build.returncode != 0 or not exe:
        info["error"] = "test build failed (exit %d)" % build.returncode
        return info
    info.update({"exe": exe, "exe_sha256": sha256_file(exe)})
    info.update(run_named_binary([exe], names, log, err_log))
    return info


def run_named_binary(cmd, names, log, err_log):
    """List the test binary `cmd`, then run exactly `names` in it, one
    thread; libtest's stdout goes to `log` and its stderr to `err_log`,
    never mixed. Returns how the listing and the run ended."""
    listing = subprocess.run(cmd + ["--list"], capture_output=True, text=True)
    present = {l[:-len(": test")] for l in listing.stdout.splitlines() if l.endswith(": test")}
    absent = [n for n in names if n not in present]
    r = subprocess.run(cmd + ["--exact", "--test-threads=1"] + list(names),
                       capture_output=True, text=True)
    with open(log, "w") as f:
        f.write(r.stdout)
    with open(err_log, "w") as f:
        f.write(r.stderr)
    return {"list_exit": listing.returncode, "listed": len(present), "absent": absent,
            "exit": r.returncode, "selected": len(parse_named(r.stdout, set(names)))}


def export_candidate(repo, candidate, dest):
    os.makedirs(dest)
    tar = git(repo, "archive", "--format=tar", candidate)
    subprocess.run(["tar", "-xm", "-C", dest], input=tar, check=True)


def input_path(ev, name):
    return os.path.join(ev, *name.split("/"))


def input_digests(ev):
    """{input: sha256 or None} of every raw input in `ev`."""
    out = {}
    for name in INPUT_FILES:
        try:
            out[name] = sha256_file(input_path(ev, name))
        except OSError:
            out[name] = None
    return out


def read_inputs(ev, names):
    """(cells, probe answers, named rows, named-test stdout) from the bound
    input files in `ev`; an unreadable or unparseable file reads as None.
    The named-test stderr is bound but never read for results."""
    def obj(name):
        try:
            return load(input_path(ev, name))
        except (OSError, ValueError):
            return None
    try:
        with open(input_path(ev, NAMED_STDOUT)) as f:
            text = f.read()
    except (OSError, ValueError):
        text = None
    named = parse_named(text, set(names)) if text is not None else None
    return obj("lab-observations.json"), obj("probe/answers.json"), named, text


# ---------------------------------------------------------------- run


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
        return finish(ev, manifest, meta, forced=3)
    tree, why = resolve_candidate(args.repo, args.candidate)
    if why is None:
        try:
            git(args.repo, "merge-base", "--is-ancestor", args.base, args.candidate)
        except (OSError, subprocess.CalledProcessError) as e:
            why = "the base %s is not an ancestor of the candidate: %s" % (args.base, e)
    if why:
        meta["input_error"] = why
        return finish(ev, manifest, meta, forced=3)
    meta["candidate_tree"] = tree
    ident, bad = verify_identity(here, args.scenarios, args.repo, args.candidate)
    meta["identity"] = ident
    meta["identity_candidate"] = args.candidate
    meta["identity_verified"] = not bad
    meta["manifest_sha256"] = sha256_file(args.scenarios)
    if bad:
        meta["identity_errors"] = bad
        return finish(ev, manifest, meta, forced=3)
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
    # Exactly named Rust tests of the candidate.
    meta["named_tests"] = run_named(src, os.path.join(work, "target-tests"),
                                    manifest["named_tests"]["features"],
                                    manifest["named_tests"]["names"],
                                    os.path.join(ev, NAMED_STDOUT), os.path.join(ev, NAMED_STDERR))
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
    return finish(ev, manifest, meta)


def finish(ev, manifest, meta, forced=None):
    """Bind the raw inputs to this run and derive the verdict from exactly
    those bytes, as an offline evaluation will."""
    meta["inputs"] = input_digests(ev)
    if forced is None:
        cells, probe, named, text = read_inputs(ev, manifest["named_tests"]["names"])
        incomplete = completion_errors(meta, manifest, text)
        meta["completion"] = incomplete
        result = evaluate(manifest, cells, probe, named, incomplete)
    else:
        result = {"cells": {}, "questions": {}, "named_tests": {}, "exit": forced}
    result["meta"] = meta
    tmp = os.path.join(ev, "results.json.tmp")
    with open(tmp, "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    os.replace(tmp, os.path.join(ev, "results.json"))
    for why in sorted((meta.get("completion") or {}).values()):
        print("INCOMPLETE: " + why)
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
    """Why `ev` holds no completed, successful final host check of this very
    run supporting a verdict of `code` ([] when it does): the wrapper's
    schema-1 record with exactly its fields, bound to this results.json,
    both snapshot files with the recorded hashes and equal to each other --
    all recomputed here -- and terminal exits that are JSON integers
    consistent with `code` (`terminal_exit_errors`)."""
    def digest(name):
        try:
            return sha256_file(os.path.join(ev, name))
        except OSError:
            return None
    path = os.path.join(ev, CLEANUP_RECORD)
    try:
        rec = load(path)
    except (OSError, ValueError) as e:
        return ["no readable completed cleanup record (%s): %s" % (CLEANUP_RECORD, e)]
    if not isinstance(rec, dict):
        return ["the cleanup record is %s, not a record" % _kind(rec)]
    errors = []
    if set(rec) != CLEANUP_FIELDS:
        errors.append("the cleanup record's fields are %s, not %s"
                      % (sorted(rec), sorted(CLEANUP_FIELDS)))
    if not _is_int(rec.get("schema")) or rec.get("schema") != 1:
        errors.append("the cleanup record's schema is %s, not the integer 1"
                      % _kind(rec.get("schema"), "absent", "schema" in rec))
    if rec.get("completed") is not True:
        errors.append("cleanup not completed (completed is %s)"
                      % _kind(rec.get("completed"), "absent", "completed" in rec))
    if rec.get("host_state") != "unchanged":
        errors.append("the wrapper's host verdict is %s, not 'unchanged'"
                      % _kind(rec.get("host_state"), "absent", "host_state" in rec))
    files = {}
    for name, key in (("results.json", "results_sha256"),
                      ("host-state-before.txt", "before_sha256"),
                      ("host-state-after.txt", "after_sha256")):
        files[name] = digest(name)
        value = rec.get(key)
        if not isinstance(value, str) or not SHA256_HEX.match(value):
            errors.append("the recorded %s is %s, not a sha256"
                          % (key, _kind(value, "absent", key in rec)))
        elif files[name] is None or files[name] != value:
            errors.append("%s is not the one the cleanup record binds" % name)
    before, after = files["host-state-before.txt"], files["host-state-after.txt"]
    if before is None or after is None:
        errors.append("a host snapshot is missing")
    elif before != after:
        errors.append("the before and after host snapshots differ")
    return errors + terminal_exit_errors(rec, code)


def terminal_exit_errors(rec, code):
    """Why the recorded terminal exits are not those of a completed run whose
    inputs give exit `code` ([] when they are): both JSON integers (never a
    boolean, float, string or null), the matrix's exit a normal 0, 1 or 3
    equal to `code`, and the wrapper's exit equal to the matrix's (the
    host was unchanged)."""
    m, h = rec.get("matrix_exit"), rec.get("harness_exit")
    if not (_is_int(m) and _is_int(h)):
        return ["the recorded exits are %s / %s, not integers"
                % (_kind(m, "absent", "matrix_exit" in rec),
                   _kind(h, "absent", "harness_exit" in rec))]
    errors = []
    if m not in (0, 1, 3):
        errors.append("the matrix did not end normally (exit %d)" % m)
    elif m != code:
        errors.append("the recorded matrix exit %d is not the verdict of its inputs (%d)"
                      % (m, code))
    if h != m:
        errors.append("the recorded exits disagree: matrix %d, harness %d" % (m, h))
    return errors


def replay_errors(args, manifest, old):
    """(errors, result): why the recorded run is not this candidate's run
    with these inputs, else the verdict recomputed from its bound inputs."""
    here = os.path.dirname(os.path.abspath(__file__))
    meta = old["meta"]
    if meta.get("candidate") != args.candidate:
        return ["the record is of candidate %s" % _kind(meta.get("candidate"))], None
    tree, why = resolve_candidate(args.repo, args.candidate)
    if why:
        return ["identity: " + why], None
    errors = []
    if meta.get("candidate_tree") != tree:
        errors.append("identity: the run's candidate tree %s is not the candidate's %s"
                      % (_kind(meta.get("candidate_tree")), tree))
    live, bad = verify_identity(here, args.scenarios, args.repo, args.candidate)
    errors += ["identity: " + e for e in bad]
    errors += ["identity: " + e for e in recorded_identity_errors(meta, live, args.candidate)]
    if meta.get("manifest_sha256") != live["manifest"]["running_sha256"]:
        errors.append("identity: the run's manifest digest %s is not the selected manifest's"
                      % _kind(meta.get("manifest_sha256")))
    inputs = meta.get("inputs")
    now = input_digests(args.evidence_dir)
    if not isinstance(inputs, dict) or set(inputs) != set(INPUT_FILES):
        errors.append("inputs: the run bound %s, not exactly %s"
                      % (_kind(inputs, "absent", "inputs" in meta), ", ".join(INPUT_FILES)))
    else:
        for name in INPUT_FILES:
            value = inputs[name]
            if not isinstance(value, str) or not SHA256_HEX.match(value):
                errors.append("inputs: the run recorded %s for %s, not a sha256"
                              % (_kind(value), name))
            elif now[name] != value:
                errors.append("inputs: %s is not the file the run bound" % name)
    if errors:
        return errors, None
    cells, probe, named, text = read_inputs(args.evidence_dir, manifest["named_tests"]["names"])
    incomplete = completion_errors(meta, manifest, text)
    res = evaluate(manifest, cells, probe, named, incomplete)
    for key in ("cells", "questions", "named_tests", "exit"):
        if key not in old or not _same_json(res[key], old[key]):
            errors.append("verdict: the recorded %s is not what the bound inputs give" % key)
    return errors, res


def evaluate_only(args):
    """Re-evaluate a finished run from its bound inputs (no new runs)."""
    try:
        manifest = load(args.scenarios)
    except (OSError, ValueError) as e:
        print("INCOMPLETE: the selected manifest cannot be read: %s" % e)
        return 3
    errors = validate(manifest)
    if errors:
        for e in errors:
            print("INVALID: " + e)
        return 3
    try:
        old = load(os.path.join(args.evidence_dir, "results.json"))
    except (OSError, ValueError):
        print("INCOMPLETE: no readable results.json")
        return 3
    if not isinstance(old, dict) or not isinstance(old.get("meta"), dict):
        print("INCOMPLETE: results.json is not a record with meta")
        return 3
    errors, res = replay_errors(args, manifest, old)
    if errors:
        for e in errors:
            print("INCOMPLETE: " + e)
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    code = res["exit"]
    for why in sorted(completion_errors(old["meta"], manifest,
                                        read_inputs(args.evidence_dir, [])[3]).values()):
        print("INCOMPLETE: " + why)
    for cid, v in sorted(res["cells"].items()):
        print("%-44s %s" % (cid, v["status"]))
    for q, v in sorted(res["questions"].items()):
        print("%-44s %s" % (q, v))
    errs = cleanup_record_errors(args.evidence_dir, code)
    if errs:
        for e in errs:
            print("INCOMPLETE: cleanup: " + e)
        print("INCOMPLETE: the inputs' verdict was exit %d; without a completed, consistent "
              "final host check of this run it qualifies nothing" % code)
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
    # Stage 7.I (`--stage echo`): the unchanged peers of the echo lab.
    ap.add_argument("--awg-go")
    ap.add_argument("--awg31-go")
    ap.add_argument("--old-boringtun")
    ap.add_argument("--old-revision")
    # Stage 7.R (`--stage responder`): the TEST-ONLY service.
    ap.add_argument("--responder")
    a = ap.parse_args(argv)
    if a.stage == "echo":
        import task7_echo
        return later_main(a, task7_echo.ECHO, ("awg_go", "awg31_go", "old_boringtun"))
    if a.stage == "responder":
        import task7_responder_stage
        return later_main(a, task7_responder_stage.RESPONDER,
                          ("awg_go", "awg31_go", "responder"))
    if a.validate:
        try:
            errors = validate(load(a.scenarios))
        except (OSError, ValueError) as e:
            errors = [str(e)]
        for e in errors:
            print("INVALID: " + e)
        if not errors:
            print("manifest valid: %d cells" % len(load(a.scenarios)["cells"]))
        if a.stage is None:
            # The manifest also carries the 7.I and 7.R sections: one
            # validation covers every stage.
            import task7_echo
            import task7_responder_stage
            for st in (task7_echo.ECHO, task7_responder_stage.RESPONDER):
                errors = errors + validate_section(a, st)
        return 3 if errors else 0
    if a.run:
        need = ("stage", "candidate", "base", "repo", "evidence_dir", "work_dir")
        if a.stage != "hints" or any(not getattr(a, k) for k in need):
            print("INVALID: --run needs --stage hints and every input")
            return 3
        try:
            return run(a)
        except Exception as e:  # never a verdict: an aborted run qualifies nothing
            print("INCOMPLETE: the run aborted: %s: %s" % (type(e).__name__, e))
            return 3
    if not (a.candidate and a.repo and a.evidence_dir):
        print("INVALID: --evaluate needs --candidate, --repo and --evidence-dir")
        return 3
    try:
        return evaluate_only(a)
    except Exception as e:  # malformed evidence is INCOMPLETE, never a crash or a PASS
        print("INCOMPLETE: the evidence cannot be evaluated: %s: %s" % (type(e).__name__, e))
        return 3


def validate_section(a, st):
    """Validate stage `st`'s section of the manifest and print the result."""
    import task7_echo
    try:
        errors = task7_echo.validate(load(a.scenarios), st)
    except (OSError, ValueError) as e:
        errors = [str(e)]
    for e in errors:
        print("INVALID: " + e)
    if not errors:
        print("%s section valid: %d cells"
              % (st.feature, len(task7_echo.section(load(a.scenarios), st)["cells"])))
    return errors


def later_main(a, st, inputs):
    """Stage `st` (7.I, 7.R): the same three modes, through task7_echo;
    `inputs` are the lab inputs its run needs besides the common ones."""
    import task7_echo
    if a.validate:
        return 3 if validate_section(a, st) else 0
    if a.run:
        need = ("candidate", "base", "repo", "evidence_dir", "work_dir") + inputs
        if any(not getattr(a, k) for k in need):
            print("INVALID: --run --stage %s needs every input, the unchanged peers included"
                  % st.feature)
            return 3
        try:
            return task7_echo.run(a, st)
        except Exception as e:  # never a verdict: an aborted run qualifies nothing
            print("INCOMPLETE: the run aborted: %s: %s" % (type(e).__name__, e))
            return 3
    if not (a.candidate and a.repo and a.evidence_dir):
        print("INVALID: --evaluate needs --candidate, --repo and --evidence-dir")
        return 3
    try:
        return task7_echo.evaluate_only(a, st)
    except Exception as e:  # malformed evidence is INCOMPLETE, never a crash or a PASS
        print("INCOMPLETE: the evidence cannot be evaluated: %s: %s" % (type(e).__name__, e))
        return 3


if __name__ == "__main__":
    sys.exit(main())
