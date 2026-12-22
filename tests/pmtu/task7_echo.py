#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""DPLPMTUD stage 7.I (configured inner echo) matrix: validation,
orchestration, verdicts. Dispatched by task7_matrix.py for `--stage echo`;
the 7.L `--stage hints` path is unchanged.

    sudo -E bash tests/pmtu/task7_matrix.sh --stage echo --candidate FULL_SHA \\
        --base BASE_SHA --repo REPO --scenarios tests/pmtu/task7_scenarios.json \\
        --evidence-dir EV --work-dir WORK --awg-go AWG_GO --awg31-go AWG31_GO \\
        --old-boringtun OLD_BT_CLI [--old-revision SHA]
    python3 tests/pmtu/task7_matrix.py --evaluate --stage echo --candidate FULL_SHA \\
        --repo REPO --scenarios tests/pmtu/task7_scenarios.json --evidence-dir EV

The stage's manifest is the `echo` section of the stage manifest. Exits:
0 every mandatory cell and named test passed, 1 a demonstrated failure,
3 incomplete (missing prerequisites, coverage, identity, an aborted
producer or a missing/inconsistent final host check). The diagnostic cell
(U-9) is recorded with its status and never changes the exit.

The verdict is recomputed from exactly the bound inputs
(lab-observations.json, witnesses.json, the named-test stdout and
stderr), with the same identity, replay and cleanup-record rules as stage
7.L. witnesses.json binds, for the candidate and stage, every cell's
witness files by role, path, size and SHA-256 (captures with tcpdump's
reports, status samples, application and ping records). Each cell is
judged on the observation re-derived from exactly those files
(`task7_echo_lab.derive`); a missing, altered or misplaced witness, or a
recorded summary that differs from what its witnesses give, leaves the
cell INCOMPLETE -- a summary never upgrades a witness to PASS.
"""

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import task7_matrix as m  # noqa: E402
import task7_echo_lab as lab  # noqa: E402

HARNESS_VERSION = "task7-echo/13"
SCHEMA_VERSION = 1
STAGE = "7.I"
MANDATORY_CELLS = (
    "t7-i-tunnel-host-v4-asym-a",
    "t7-i-tunnel-host-v4-asym-b",
    "t7-i-echo-blocked",
    "t7-i-ptb-blocked-echo-allowed",
    "t7-i-beyond-peer-segment",
    "t7-i-no-responder",
    "t7-i-user-ping-delivered",
    "t7-i-stock-wg-plain",
    "t7-i-awg-s4-64",
    "t7-i-ipv6-inner",
)
DIAGNOSTIC_CELLS = ("t7-i-remote-handshake-observation",)
OBSERVATIONS = {"status", "capture", "application", "oracle"}
IDENTITY_FILES = ("task7_matrix.py", "task7_echo.py", "task7_echo_lab.py", "task7_matrix.sh",
                  "task6_lab.py", "task6_pcap.py")
IDENTITY_ENTRIES = IDENTITY_FILES + ("manifest",)
NAMED_STDOUT = m.NAMED_STDOUT
NAMED_STDERR = m.NAMED_STDERR
WITNESSES = "witnesses.json"
INPUT_FILES = ("lab-observations.json", WITNESSES, NAMED_STDOUT, NAMED_STDERR)
WITNESS_FAILURES = (lab.SetupError, lab.task6_pcap.CaptureError, OSError, ValueError, KeyError,
                    TypeError, IndexError)
REQUIRED_NAMED = tuple("device::pmtu_tests::echo_device::" + n for n in (
    "secondary_rx7_deadline_equality",
    "secondary_rx8_adoption_cancels_first",
    "secondary_rx9_unowned_dropped",
    "echo_claim_collision_documented",
    "echo_late_reply_without_pending",
    "echo_duplicate_reply",
    "echo_allowed_ips_drift_stops",
    "echo_unqualified_transport_disabled",
    "task7_i_forward_1500_reverse_1280",
    "task7_i_forward_1280_reverse_1500",
    "task7_i_echo_blocked_unreachable_falls_back_l",
    "task7_i_outer_ptb_blocked_echo_allowed",
    "task7_i_beyond_peer_inner_segment_drop",
    "task7_i_e_preferred_then_secondary",
    "task7_i_required_refuses_secondary",
    "task7_i_downgrade_no_cap_increase",
    "task7_i_rekey_branch_r",
    "task7_i_many_peers_share_initiation_budget",
    "task7_i_retained_state_bounded",
    "task7_i_e_regression_unchanged",
    "task7_i_update_reserves_new_epoch_before_any_request",
    "uapi_echo_update_follows_e_first",
    "uapi_echo_update_retains_local_bound",
))


def section(manifest):
    return manifest.get("echo") if isinstance(manifest, dict) else None


def validate(manifest):
    """The problems with the manifest's `echo` section (empty when valid)."""
    sec = section(manifest)
    if not isinstance(sec, dict):
        return ["the manifest has no echo section"]
    errors = []
    m._forbidden(sec, "echo", errors)
    if sec.get("schema") != SCHEMA_VERSION:
        errors.append("echo.schema must be %d" % SCHEMA_VERSION)
    if sec.get("harness") != HARNESS_VERSION:
        errors.append("echo.harness must be %r" % HARNESS_VERSION)
    if sec.get("stage") != STAGE or sec.get("stage_feature") != "echo":
        errors.append("echo.stage must be 7.I / echo")
    named = sec.get("named_tests") or {}
    names = named.get("names")
    if not isinstance(names, list) or not names or len(set(names)) != len(names):
        errors.append("echo.named_tests.names must be a non-empty list of unique names")
    elif any(not isinstance(n, str) or "::" not in n for n in names):
        errors.append("echo.named_tests.names must be full harness names")
    else:
        for n in REQUIRED_NAMED:
            if n not in names:
                errors.append("required named test %s is missing" % n)
    if not isinstance(named.get("features"), str):
        errors.append("echo.named_tests.features must be a feature list")
    cells = sec.get("cells")
    if not isinstance(cells, list):
        return errors + ["echo.cells must be a list"]
    seen = set()
    for i, c in enumerate(cells):
        where = "echo.cells[%d]" % i
        if not isinstance(c, dict):
            errors.append("%s is not an object" % where)
            continue
        cid = c.get("id")
        if cid not in MANDATORY_CELLS + DIAGNOSTIC_CELLS:
            errors.append("%s: unknown cell %r" % (where, cid))
            continue
        if cid in seen:
            errors.append("%s: duplicate id %s" % (where, cid))
        seen.add(cid)
        if c.get("method") != "real_kernel":
            errors.append("%s: method must be real_kernel" % cid)
        obs = c.get("observations")
        if not isinstance(obs, list) or set(obs) != OBSERVATIONS:
            errors.append("%s: observations must be %s" % (cid, sorted(OBSERVATIONS)))
        want = cid in MANDATORY_CELLS
        if c.get("mandatory") is not want:
            errors.append("%s: mandatory must be %s" % (cid, want))
        checks = c.get("checks")
        if not isinstance(checks, list) or not checks:
            errors.append("%s: no checks" % cid)
            continue
        for j, ch in enumerate(checks):
            w = "%s.checks[%d]" % (cid, j)
            if not isinstance(ch, dict) or not isinstance(ch.get("metric"), str):
                errors.append("%s: a check needs a metric" % w)
                continue
            if ch.get("op") not in m.OPS:
                errors.append("%s: unknown op %r" % (w, ch.get("op")))
            if ("value" in ch) == ("ref" in ch):
                errors.append("%s: exactly one of value or ref" % w)
    for cid in MANDATORY_CELLS + DIAGNOSTIC_CELLS:
        if cid not in seen:
            errors.append("cell %s is missing" % cid)
    return errors


def evaluate(sec, observations, named, incomplete=None):
    """Every cell's status, the named-test rows and the exit (0/1/3)."""
    incomplete = incomplete or {}
    if incomplete.get("named") or not isinstance(named, dict):
        named = None
    if not isinstance(observations, dict):
        observations = None
    cells = {}
    for c in sec["cells"]:
        obs = (observations or {}).get(c["id"])
        if obs is not None and not isinstance(obs, dict):
            obs = {"incomplete": "the recorded observation is not a record"}
        st, why = m.evaluate_cell(c, obs)
        conf = obs.get("confirmations") if isinstance(obs, dict) else None
        if st != "PASS" and isinstance(conf, dict) and "supported" not in conf:
            # Name each confirmation (or count) its witnesses do not support.
            why = why + ["unsupported: %s" % u for u in conf.get("unsupported") or []]
        cells[c["id"]] = {"status": st, "details": why, "method": c["method"],
                          "mandatory": c["mandatory"]}
    tests = {}
    for n in sec["named_tests"]["names"]:
        r = (named or {}).get(n)
        tests[n] = {"passed": "PASS", "failed": "FAIL"}.get(r, "INCOMPLETE")
    statuses = ([v["status"] for v in cells.values() if v["mandatory"]]
                + list(tests.values()))
    if "FAIL" in statuses:
        code = 1
    elif "INCOMPLETE" in statuses or any(s not in ("PASS",) for s in statuses):
        code = 3
    else:
        code = 0
    return {"cells": cells, "named_tests": tests, "exit": code}


def verify_identity(scenarios, repo, candidate):
    ident, errors = {}, []
    pairs = [(n, os.path.join(HERE, n), "tests/pmtu/" + n) for n in IDENTITY_FILES]
    pairs.append(("manifest", os.path.abspath(scenarios), m.CANDIDATE_MANIFEST))
    for name, running, rel in pairs:
        try:
            mine = m.sha256_file(running)
        except OSError:
            mine = None
        blob = m.candidate_blob(repo, candidate, rel)
        theirs = m.hashlib.sha256(blob).hexdigest() if blob is not None else None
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
    errors = []
    if meta.get("identity_verified") is not True:
        errors.append("the run recorded no verified identity")
    if meta.get("identity_candidate") != candidate:
        errors.append("the recorded identity is for candidate %s"
                      % m._kind(meta.get("identity_candidate")))
    rec = meta.get("identity")
    if not isinstance(rec, dict):
        return errors + ["the run recorded no identity mapping"]
    for name in sorted(set(rec) - set(IDENTITY_ENTRIES)):
        errors.append("%s: not an identity entry of this stage" % name)
    for name in IDENTITY_ENTRIES:
        want = live[name]["candidate_sha256"]
        got = rec.get(name)
        if not isinstance(got, dict):
            errors.append("%s: the run recorded no identity entry" % name)
            continue
        for field in m.IDENTITY_FIELDS:
            value = got.get(field)
            if not isinstance(value, str) or not m.SHA256_HEX.match(value):
                errors.append("%s: the recorded %s is %s, not a sha256"
                              % (name, field, m._kind(value)))
            elif value != want:
                errors.append("%s: the run recorded %s %s, the candidate holds %s"
                              % (name, field, value, want or "(no blob)"))
    return errors


def input_digests(ev):
    out = {}
    for name in INPUT_FILES:
        try:
            out[name] = m.sha256_file(m.input_path(ev, name))
        except OSError:
            out[name] = None
    return out


def run_peers(meta):
    """The run's record of the peer binaries (`meta.lab.peers`), or None."""
    lab_meta = meta.get("lab") if isinstance(meta, dict) else None
    return lab_meta.get("peers") if isinstance(lab_meta, dict) else None


def witnessed(ev, sec, recorded, doc, candidate, peers):
    """Every cell's observation as its bound witness files give it.
    `recorded` is the run's summary (lab-observations.json), `doc` the
    witness inventory (witnesses.json). A cell the run recorded as
    incomplete stays so; otherwise the inventory must bind exactly the
    cell's witnesses, each intact, the derivation must succeed, and the
    summary must equal the derived observation -- else the cell is
    incomplete. `peers` is the run's record of the peer binaries, which
    each cell's sender digest must match. Only derived observations are
    judged."""
    out = {}
    why = None
    if not isinstance(doc, dict):
        why = "no readable witness inventory (%s)" % WITNESSES
    else:
        for key, want in (("schema", 1), ("harness", HARNESS_VERSION), ("stage", STAGE),
                          ("candidate", candidate)):
            if doc.get(key) != want:
                why = "%s records %s %s, not %s" % (WITNESSES, key, m._kind(doc.get(key)), want)
                break
        else:
            if not isinstance(doc.get("cells"), dict):
                why = "%s has no per-cell inventory" % WITNESSES
    for c in sec["cells"]:
        cid = c["id"]
        rec = recorded.get(cid) if isinstance(recorded, dict) else None
        if isinstance(rec, dict) and "incomplete" in rec:
            out[cid] = rec
            continue
        if why:
            out[cid] = {"incomplete": "witnesses: " + why}
            continue
        bad = lab.witness_errors(ev, cid, doc["cells"].get(cid))
        if bad is None:
            try:
                derived = lab.derive(ev, cid, peers)
            except WITNESS_FAILURES as e:
                bad = "%s: %s" % (type(e).__name__, e)
        if bad is not None:
            out[cid] = {"incomplete": "witnesses: " + bad}
        elif not isinstance(rec, dict):
            out[cid] = {"incomplete": "no recorded observation for its witnesses"}
        elif not m._same_json(lab.norm(rec), derived):
            keys = sorted(k for k in set(rec) | set(derived)
                          if not m._same_json(lab.norm(rec).get(k), derived.get(k)))
            out[cid] = {"incomplete": "witnesses: the recorded summary is not what its "
                                      "witnesses give (%s)" % ", ".join(keys[:8])}
        else:
            out[cid] = derived
    return out


def read_inputs(ev, names, candidate, peers):
    try:
        recorded = m.load(m.input_path(ev, "lab-observations.json"))
    except (OSError, ValueError):
        recorded = None
    try:
        doc = m.load(m.input_path(ev, WITNESSES))
    except (OSError, ValueError):
        doc = None
    cells = None
    if isinstance(recorded, dict):
        sec = {"cells": [{"id": cid} for cid in MANDATORY_CELLS + DIAGNOSTIC_CELLS]}
        cells = witnessed(ev, sec, recorded, doc, candidate, peers)
    try:
        with open(m.input_path(ev, NAMED_STDOUT)) as f:
            text = f.read()
    except (OSError, ValueError):
        text = None
    named = m.parse_named(text, set(names)) if text is not None else None
    return cells, named, text


def completion_errors(meta, sec, text):
    out = {}
    why = m.named_completion(meta.get("named_tests"), sec["named_tests"]["names"], text)
    inputs = meta.get("inputs")
    if not why and not (isinstance(inputs, dict) and isinstance(inputs.get(NAMED_STDERR), str)):
        why = "the named-test stderr (%s) was not recorded with the run" % NAMED_STDERR
    if why:
        out["named"] = why
    return out


def finish(ev, sec, meta, forced=None):
    meta["inputs"] = input_digests(ev)
    if forced is None:
        cells, named, text = read_inputs(ev, sec["named_tests"]["names"], meta.get("candidate"),
                                         run_peers(meta))
        incomplete = completion_errors(meta, sec, text)
        meta["completion"] = incomplete
        result = evaluate(sec, cells, named, incomplete)
    else:
        result = {"cells": {}, "named_tests": {}, "exit": forced}
    result["meta"] = meta
    tmp = os.path.join(ev, "results.json.tmp")
    with open(tmp, "w") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    os.replace(tmp, os.path.join(ev, "results.json"))
    for why in sorted((meta.get("completion") or {}).values()):
        print("INCOMPLETE: " + why)
    for cid, v in sorted(result["cells"].items()):
        print("%-40s %s%s %s" % (cid, v["status"], "" if v["mandatory"] else " (diagnostic)",
                                  "; ".join(v["details"])[:300]))
    bad = {n: v for n, v in result["named_tests"].items() if v != "PASS"}
    print("named tests: %d, not passed: %s" % (len(result["named_tests"]), bad or "none"))
    print("matrix exit %d" % result["exit"])
    return result["exit"]


def run(args):
    manifest = m.load(args.scenarios)
    errors = validate(manifest)
    sec = section(manifest) or {"named_tests": {"names": []}, "cells": []}
    ev, work = args.evidence_dir, args.work_dir
    os.makedirs(ev, exist_ok=True)
    meta = {"harness": HARNESS_VERSION, "stage": STAGE, "candidate": args.candidate,
            "base": args.base, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if errors:
        meta["manifest_errors"] = errors
        return finish(ev, sec, meta, forced=3)
    tree, why = m.resolve_candidate(args.repo, args.candidate)
    if why is None:
        try:
            m.git(args.repo, "merge-base", "--is-ancestor", args.base, args.candidate)
        except (OSError, subprocess.CalledProcessError) as e:
            why = "the base %s is not an ancestor of the candidate: %s" % (args.base, e)
    if why:
        meta["input_error"] = why
        return finish(ev, sec, meta, forced=3)
    meta["candidate_tree"] = tree
    ident, bad = verify_identity(args.scenarios, args.repo, args.candidate)
    meta["identity"] = ident
    meta["identity_candidate"] = args.candidate
    meta["identity_verified"] = not bad
    meta["manifest_sha256"] = m.sha256_file(args.scenarios)
    if bad:
        meta["identity_errors"] = bad
        return finish(ev, sec, meta, forced=3)
    src = os.path.join(work, "src")
    m.export_candidate(args.repo, args.candidate, src)
    meta["named_tests"] = m.run_named(src, os.path.join(work, "target-tests"),
                                      sec["named_tests"]["features"], sec["named_tests"]["names"],
                                      os.path.join(ev, NAMED_STDOUT), os.path.join(ev, NAMED_STDERR))
    sys.path.insert(0, os.path.join(src, "tests/pmtu"))
    import task7_echo_lab  # the candidate's own copy, identity checked above

    class A:
        pass
    a = A()
    a.tag, a.work_dir, a.repo = task7_echo_lab.LAB_TAG, work, args.repo
    a.old_boringtun, a.awg_go, a.awg31_go = args.old_boringtun, args.awg_go, args.awg31_go
    a.old_revision = args.old_revision
    runner = task7_echo_lab.Lab7I(ev, src, a)
    runner.ns_file = os.path.join(ev, "namespaces.txt")
    try:
        cells = runner.run_cells([c["id"] for c in sec["cells"]])
    finally:
        runner.cleanup()
    meta["lab"] = runner.meta
    with open(os.path.join(ev, "lab-observations.json"), "w") as f:
        json.dump(cells, f, indent=1, sort_keys=True, default=task7_echo_lab.default)
    with open(os.path.join(ev, WITNESSES), "w") as f:
        json.dump({"schema": 1, "harness": HARNESS_VERSION, "stage": STAGE,
                   "candidate": args.candidate, "cells": runner.witnesses}, f, indent=1,
                  sort_keys=True)
    return finish(ev, sec, meta)


def replay_errors(args, sec, old):
    meta = old["meta"]
    if meta.get("candidate") != args.candidate:
        return ["the record is of candidate %s" % m._kind(meta.get("candidate"))], None
    if meta.get("stage") != STAGE or meta.get("harness") != HARNESS_VERSION:
        return ["the record is of stage %s / %s" % (m._kind(meta.get("stage")),
                                                   m._kind(meta.get("harness")))], None
    tree, why = m.resolve_candidate(args.repo, args.candidate)
    if why:
        return ["identity: " + why], None
    errors = []
    if meta.get("candidate_tree") != tree:
        errors.append("identity: the run's candidate tree is not the candidate's %s" % tree)
    live, bad = verify_identity(args.scenarios, args.repo, args.candidate)
    errors += ["identity: " + e for e in bad]
    errors += ["identity: " + e for e in recorded_identity_errors(meta, live, args.candidate)]
    if meta.get("manifest_sha256") != live["manifest"]["running_sha256"]:
        errors.append("identity: the run's manifest digest is not the selected manifest's")
    inputs = meta.get("inputs")
    now = input_digests(args.evidence_dir)
    if not isinstance(inputs, dict) or set(inputs) != set(INPUT_FILES):
        errors.append("inputs: the run bound %s, not exactly %s"
                      % (m._kind(inputs), ", ".join(INPUT_FILES)))
    else:
        for name in INPUT_FILES:
            value = inputs[name]
            if not isinstance(value, str) or not m.SHA256_HEX.match(value):
                errors.append("inputs: the run recorded %s for %s, not a sha256"
                              % (m._kind(value), name))
            elif now[name] != value:
                errors.append("inputs: %s is not the file the run bound" % name)
    if errors:
        return errors, None
    cells, named, text = read_inputs(args.evidence_dir, sec["named_tests"]["names"],
                                     args.candidate, run_peers(meta))
    incomplete = completion_errors(meta, sec, text)
    res = evaluate(sec, cells, named, incomplete)
    for key in ("cells", "named_tests", "exit"):
        if key not in old or not m._same_json(res[key], old[key]):
            errors.append("verdict: the recorded %s is not what the bound inputs give" % key)
    return errors, res


def evaluate_only(args):
    try:
        manifest = m.load(args.scenarios)
    except (OSError, ValueError) as e:
        print("INCOMPLETE: the selected manifest cannot be read: %s" % e)
        return 3
    errors = validate(manifest)
    if errors:
        for e in errors:
            print("INVALID: " + e)
        return 3
    sec = section(manifest)
    try:
        old = m.load(os.path.join(args.evidence_dir, "results.json"))
    except (OSError, ValueError):
        print("INCOMPLETE: no readable results.json")
        return 3
    if not isinstance(old, dict) or not isinstance(old.get("meta"), dict):
        print("INCOMPLETE: results.json is not a record with meta")
        return 3
    errors, res = replay_errors(args, sec, old)
    if errors:
        for e in errors:
            print("INCOMPLETE: " + e)
        print("INCOMPLETE: not a qualification evaluation of this candidate")
        return 3
    code = res["exit"]
    for cid, v in sorted(res["cells"].items()):
        why = "" if v["status"] == "PASS" else " " + "; ".join(v["details"])[:600]
        print("%-40s %s%s%s" % (cid, v["status"], "" if v["mandatory"] else " (diagnostic)", why))
    errs = m.cleanup_record_errors(args.evidence_dir, code)
    if errs:
        for e in errs:
            print("INCOMPLETE: cleanup: " + e)
        print("INCOMPLETE: the inputs' verdict was exit %d; without a completed, consistent "
              "final host check of this run it qualifies nothing" % code)
        return 3
    print("offline evaluation exit %d" % code)
    return code
