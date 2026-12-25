#!/usr/bin/env python3
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""DPLPMTUD stage 7.R (configured BTPR1 responder) matrix. Dispatched by
task7_matrix.py for `--stage responder`.

    sudo -E bash tests/pmtu/task7_matrix.sh --stage responder --candidate FULL_SHA \\
        --base BASE_SHA --repo REPO --scenarios tests/pmtu/task7_scenarios.json \\
        --evidence-dir EV --work-dir WORK --awg-go AWG_GO --awg31-go AWG31_GO \\
        --responder tests/pmtu/task7_responder.py
    python3 tests/pmtu/task7_matrix.py --evaluate --stage responder --candidate FULL_SHA \\
        --repo REPO --scenarios tests/pmtu/task7_scenarios.json --evidence-dir EV

The engine -- validation, identity, orchestration, the witness inventory, the
offline replay and the exits (0 PASS, 1 a demonstrated failure, 3 incomplete)
-- is stage 7.I's (task7_echo.py) run with this stage's record: the manifest's
`responder` section, six mandatory cells and no diagnostic one, and the lab
module that derives each cell from its witnesses (task7_responder_lab.py).
The test service, its independent codec and the lab modules are all identity
files: the run and the evaluator require the candidate's committed bytes.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import task7_echo as engine  # noqa: E402
import task7_matrix as m  # noqa: E402
import task7_responder_lab as lab  # noqa: E402

DEVICE = "device::pmtu_tests::echo_device::responder::"
PORTABLE = "pmtu::responder::tests::"
REQUIRED_NAMED = ("pmtu::tests::public_constructor_accepts_r",) + tuple(DEVICE + n for n in (
    "task7_r_forward_1500_reverse_1280",
    "task7_r_forward_1280_reverse_1500",
    "task7_r_no_service_unconfirmed",
    "task7_r_beyond_peer_scope",
    "task7_r_rotation",
    "task7_r_e_regression_unchanged",
    "task7_r_required_refuses_secondary",
    "task7_r_switches_with_echo_both_ways",
    "task7_r_update_reserves_new_epoch_before_any_request",
    "task7_r_drift_stops_and_reentry",
    "task7_r_stopped_secondary_refuses_required",
    "task7_r_stopped_secondary_removed_once",
    "task7_r_stopped_secondary_restarts_with_profile",
    "task7_r_held_request_follows_the_facts",
    "task7_r_rekey_branch_r",
    "task7_r_status_and_debug_never_show_the_secret",
    "uapi_responder_update_follows_e_first",
    "uapi_responder_update_retains_local_bound",
    "responder_duplicate_ack",
    "small_service_ack_can_have_large_awg_envelope",
)) + tuple(PORTABLE + n for n in (
    "responder_vectors_r_k_r_v1_r_v2",
    "responder_boundary_cases",
    "responder_s4_1064_refused",
    "responder_hard_cap_207_unavailable",
    "responder_credential_change_invalidates",
    "responder_target_change_requires_credential",
    "responder_target_and_credential_one_transition_reason_23",
    "responder_secret_never_formatted",
    "responder_credential_wrapper_is_zeroizing",
    "responder_credential_values",
    "responder_epoch_port_range_and_failures",
    "responder_wrong_key_id",
    "responder_wrong_epoch",
    "responder_wrong_nonce",
    "responder_wrong_sequence",
    "responder_wrong_mapping",
    "responder_wrong_received_len",
    "responder_wrong_request_tag",
    "responder_wrong_ack_tag",
    "responder_wrong_header_fields",
    "responder_ack_length_143",
    "responder_ack_length_145",
    "responder_bad_udp_checksum",
    "responder_wrong_port_not_claimed",
    "responder_fragmented_ack_rejected",
    "responder_old_session_stale",
    "responder_wrong_addresses",
    "responder_padded_receive_rows",
))


def prepare(args):
    """Whether `--responder` names the service this stage runs: the
    candidate's committed file, by content (the identity check covers the
    copy beside this module, which is the one started)."""
    path = getattr(args, "responder", None)
    try:
        if path and m.sha256_file(path) == lab.service_digest():
            return None
    except OSError:
        pass
    return "%s: --responder %r is not the candidate's test service" % (lab.SERVICE, path)


RESPONDER = engine.Stage(
    feature="responder", name="7.R", harness="task7-responder/7", mandatory=lab.MANDATORY,
    diagnostic=(), observations={"status", "capture", "application", "oracle"},
    identity_files=engine.IDENTITY_FILES + (
        "task7_responder_stage.py", "task7_responder_lab.py", "task7_responder.py",
        "task7_vectors.py"),
    required_named=REQUIRED_NAMED, lab=lab, runner="Lab7R", prepare=prepare)
