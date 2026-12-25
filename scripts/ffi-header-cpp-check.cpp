// Copyright (c) 2024-2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
//
// Check that wireguard_ffi.h is usable from C++ and that its declarations keep
// C linkage.
//
// The consumer this header is written for is a C++ product, so "a client
// translation unit that includes this header must compile" has to mean C++ as
// well. Without the `extern "C"` guard in the header, this file still compiles
// -- the failure is a link error at integration time, which no compile-only
// check can see. So the CI step that builds this file also greps the object's
// undefined symbols: the reference below must appear unmangled, as
// `new_tunnel_with_awg_params`, and not as a C++-mangled name that will never
// match the Rust `#[no_mangle] extern "C"` export.
//
// Kept separate from ffi-layout-check.c because that file is C by
// construction: `_Static_assert` and its `#error` guard on `__STDC_VERSION__`
// mean it cannot be compiled as C++ at all.
//
// Nothing here runs.

#include "../boringtun/src/wireguard_ffi.h"

// Referencing the newest entry point is what puts its symbol in the object's
// undefined list. The signature is written out rather than deduced so a
// parameter-type change on either side is a compile error here too.
static struct wireguard_tunnel *(*const check_ctor)(
    const char *, const char *, const char *, uint16_t, uint32_t,
    const struct wireguard_awg_params *, const char *) = new_tunnel_with_awg_params;

// One legacy constructor as well, so the check covers the pre-existing surface
// the client links against today and not only the new struct form.
static struct wireguard_tunnel *(*const check_legacy)(
    const char *, const char *, const char *, uint16_t, uint32_t, uint32_t, uint32_t,
    uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) = new_tunnel;

// The MTU setter, which is the only entry point a caller must reach *after*
// construction to keep content padding correct across a roam. A constructor
// whose symbol resolves is no use if the refresh does not.
static bool (*const check_mtu)(const struct wireguard_tunnel *, uint32_t) =
    wireguard_set_content_padding_mtu;

// The C++ side of the layout contract. The Rust and C guards both pin these;
// a C++ compiler is a third implementation of the same rules, and it is the
// one the consumer actually uses.
static_assert(sizeof(struct wireguard_awg_range) == 8, "range must be two uint32_t");
static_assert(sizeof(struct wireguard_awg_params) == 168, "params size is the ABI anchor");
static_assert(offsetof(struct wireguard_awg_params, header_protection_key) == 128,
              "header_protection_key moved");
static_assert(offsetof(struct wireguard_awg_params, random_trailers) == 160,
              "random_trailers moved");
static_assert(offsetof(struct wireguard_awg_params, disable_cookies) == 164,
              "disable_cookies moved");

// The metadata entry points and their struct, as the C++ consumer sees them.
static struct wireguard_result (*const check_read_ex)(
    const struct wireguard_tunnel *, const uint8_t *, uint32_t, uint8_t *, uint32_t,
    struct wireguard_packet_info *) = wireguard_read_ex;
static struct wireguard_result (*const check_write_ex)(
    const struct wireguard_tunnel *, const uint8_t *, uint32_t, uint8_t *, uint32_t,
    struct wireguard_packet_info *) = wireguard_write_ex;
static struct wireguard_result (*const check_tick_ex)(
    const struct wireguard_tunnel *, uint8_t *, uint32_t,
    struct wireguard_packet_info *) = wireguard_tick_ex;
static struct wireguard_result (*const check_force_ex)(
    const struct wireguard_tunnel *, uint8_t *, uint32_t,
    struct wireguard_packet_info *) = wireguard_force_handshake_ex;
static_assert(sizeof(struct wireguard_packet_info) == 48, "packet_info must be 48 bytes");
static_assert(alignof(struct wireguard_packet_info) == 4, "packet_info must be 4-aligned");
static_assert(offsetof(struct wireguard_packet_info, written_size) == 16, "written_size moved");
static_assert(offsetof(struct wireguard_packet_info, op_seq_lo) == 36, "op_seq_lo moved");
static_assert(offsetof(struct wireguard_packet_info, burst_due_ms) == 44, "burst_due_ms moved");

// Returns the addresses OF the pointers, never the pointers themselves: a
// function pointer compared against null is a diagnosable tautology under
// -Wall, and converting one to an object pointer is not conforming.
extern "C" const void *wg_ffi_cpp_check_anchor(int which);
const void *wg_ffi_cpp_check_anchor(int which)
{
    switch (which) {
    case 0:
        return (const void *)&check_ctor;
    case 1:
        return (const void *)&check_legacy;
    case 2:
        return (const void *)&check_read_ex;
    case 3:
        return (const void *)&check_write_ex;
    case 4:
        return (const void *)&check_tick_ex;
    case 5:
        return (const void *)&check_force_ex;
    default:
        return (const void *)&check_mtu;
    }
}

// The DPLPMTUD ABI as the C++ consumer sees it: every record field and every
// entry point, with C linkage (the CI greps the nine symbols unmangled).
#define ALIGNOF(t) alignof(t)
#define FIELD_SIZE(t, f) sizeof(((t *)0)->f)
static_assert(WIREGUARD_ERROR_PMTU_API_REQUIRED == 20, "error 20 appended");
static_assert(sizeof(struct wgp_u64) == 8 && ALIGNOF(struct wgp_u64) == 4, "wgp_u64 is two uint32_t");
static_assert(offsetof(struct wgp_u64, lo) == 0 && offsetof(struct wgp_u64, hi) == 4, "wgp_u64 is lo then hi");
static_assert(sizeof(struct wgp_hdr) == 16 && ALIGNOF(struct wgp_hdr) == 4, "wgp_hdr is 16 bytes");
static_assert(offsetof(struct wgp_hdr, struct_size) == 0 && FIELD_SIZE(struct wgp_hdr, struct_size) == 4, "wgp_hdr.struct_size moved");
static_assert(offsetof(struct wgp_hdr, abi_version) == 4 && FIELD_SIZE(struct wgp_hdr, abi_version) == 4, "wgp_hdr.abi_version moved");
static_assert(offsetof(struct wgp_hdr, flags) == 8 && FIELD_SIZE(struct wgp_hdr, flags) == 4, "wgp_hdr.flags moved");
static_assert(offsetof(struct wgp_hdr, reserved) == 12 && FIELD_SIZE(struct wgp_hdr, reserved) == 4, "wgp_hdr.reserved moved");
static_assert(sizeof(struct wgp_config_v1) == 64 && ALIGNOF(struct wgp_config_v1) == 4, "wgp_config_v1 is 64 bytes, 4-aligned");
static_assert(offsetof(struct wgp_config_v1, hdr) == 0 && FIELD_SIZE(struct wgp_config_v1, hdr) == 16, "wgp_config_v1.hdr moved");
static_assert(offsetof(struct wgp_config_v1, policy) == 16 && FIELD_SIZE(struct wgp_config_v1, policy) == 4, "wgp_config_v1.policy moved");
static_assert(offsetof(struct wgp_config_v1, family) == 20 && FIELD_SIZE(struct wgp_config_v1, family) == 4, "wgp_config_v1.family moved");
static_assert(offsetof(struct wgp_config_v1, base_u) == 24 && FIELD_SIZE(struct wgp_config_v1, base_u) == 4, "wgp_config_v1.base_u moved");
static_assert(offsetof(struct wgp_config_v1, floor_u) == 28 && FIELD_SIZE(struct wgp_config_v1, floor_u) == 4, "wgp_config_v1.floor_u moved");
static_assert(offsetof(struct wgp_config_v1, maximum_u) == 32 && FIELD_SIZE(struct wgp_config_v1, maximum_u) == 4, "wgp_config_v1.maximum_u moved");
static_assert(offsetof(struct wgp_config_v1, fallback_u) == 36 && FIELD_SIZE(struct wgp_config_v1, fallback_u) == 4, "wgp_config_v1.fallback_u moved");
static_assert(offsetof(struct wgp_config_v1, bootstrap_u) == 40 && FIELD_SIZE(struct wgp_config_v1, bootstrap_u) == 4, "wgp_config_v1.bootstrap_u moved");
static_assert(offsetof(struct wgp_config_v1, receive_max_u) == 44 && FIELD_SIZE(struct wgp_config_v1, receive_max_u) == 4, "wgp_config_v1.receive_max_u moved");
static_assert(offsetof(struct wgp_config_v1, host_features) == 48 && FIELD_SIZE(struct wgp_config_v1, host_features) == 4, "wgp_config_v1.host_features moved");
static_assert(offsetof(struct wgp_config_v1, profile_id) == 52 && FIELD_SIZE(struct wgp_config_v1, profile_id) == 4, "wgp_config_v1.profile_id moved");
static_assert(offsetof(struct wgp_config_v1, reserved) == 56 && FIELD_SIZE(struct wgp_config_v1, reserved) == 8, "wgp_config_v1.reserved moved");
static_assert(sizeof(struct wgp_path_v1) == 56 && ALIGNOF(struct wgp_path_v1) == 4, "wgp_path_v1 is 56 bytes, 4-aligned");
static_assert(offsetof(struct wgp_path_v1, hdr) == 0 && FIELD_SIZE(struct wgp_path_v1, hdr) == 16, "wgp_path_v1.hdr moved");
static_assert(offsetof(struct wgp_path_v1, path_generation) == 16 && FIELD_SIZE(struct wgp_path_v1, path_generation) == 8, "wgp_path_v1.path_generation moved");
static_assert(offsetof(struct wgp_path_v1, profile_generation) == 24 && FIELD_SIZE(struct wgp_path_v1, profile_generation) == 8, "wgp_path_v1.profile_generation moved");
static_assert(offsetof(struct wgp_path_v1, hard_u) == 32 && FIELD_SIZE(struct wgp_path_v1, hard_u) == 4, "wgp_path_v1.hard_u moved");
static_assert(offsetof(struct wgp_path_v1, ip_header_bytes) == 36 && FIELD_SIZE(struct wgp_path_v1, ip_header_bytes) == 4, "wgp_path_v1.ip_header_bytes moved");
static_assert(offsetof(struct wgp_path_v1, qualification_bits) == 40 && FIELD_SIZE(struct wgp_path_v1, qualification_bits) == 4, "wgp_path_v1.qualification_bits moved");
static_assert(offsetof(struct wgp_path_v1, family) == 44 && FIELD_SIZE(struct wgp_path_v1, family) == 4, "wgp_path_v1.family moved");
static_assert(offsetof(struct wgp_path_v1, reserved) == 48 && FIELD_SIZE(struct wgp_path_v1, reserved) == 8, "wgp_path_v1.reserved moved");
static_assert(sizeof(struct wgp_rx_v1) == 104 && ALIGNOF(struct wgp_rx_v1) == 4, "wgp_rx_v1 is 104 bytes, 4-aligned");
static_assert(offsetof(struct wgp_rx_v1, hdr) == 0 && FIELD_SIZE(struct wgp_rx_v1, hdr) == 16, "wgp_rx_v1.hdr moved");
static_assert(offsetof(struct wgp_rx_v1, candidate_path) == 16 && FIELD_SIZE(struct wgp_rx_v1, candidate_path) == 56, "wgp_rx_v1.candidate_path moved");
static_assert(offsetof(struct wgp_rx_v1, source_family) == 72 && FIELD_SIZE(struct wgp_rx_v1, source_family) == 4, "wgp_rx_v1.source_family moved");
static_assert(offsetof(struct wgp_rx_v1, source_port) == 76 && FIELD_SIZE(struct wgp_rx_v1, source_port) == 4, "wgp_rx_v1.source_port moved");
static_assert(offsetof(struct wgp_rx_v1, source_address) == 80 && FIELD_SIZE(struct wgp_rx_v1, source_address) == 16, "wgp_rx_v1.source_address moved");
static_assert(offsetof(struct wgp_rx_v1, original_u) == 96 && FIELD_SIZE(struct wgp_rx_v1, original_u) == 4, "wgp_rx_v1.original_u moved");
static_assert(offsetof(struct wgp_rx_v1, receive_flags) == 100 && FIELD_SIZE(struct wgp_rx_v1, receive_flags) == 4, "wgp_rx_v1.receive_flags moved");
static_assert(sizeof(struct wgp_limits_v1) == 32 && ALIGNOF(struct wgp_limits_v1) == 4, "wgp_limits_v1 is 32 bytes, 4-aligned");
static_assert(offsetof(struct wgp_limits_v1, hdr) == 0 && FIELD_SIZE(struct wgp_limits_v1, hdr) == 16, "wgp_limits_v1.hdr moved");
static_assert(offsetof(struct wgp_limits_v1, transport_u) == 16 && FIELD_SIZE(struct wgp_limits_v1, transport_u) == 4, "wgp_limits_v1.transport_u moved");
static_assert(offsetof(struct wgp_limits_v1, control_u) == 20 && FIELD_SIZE(struct wgp_limits_v1, control_u) == 4, "wgp_limits_v1.control_u moved");
static_assert(offsetof(struct wgp_limits_v1, candidate_u) == 24 && FIELD_SIZE(struct wgp_limits_v1, candidate_u) == 4, "wgp_limits_v1.candidate_u moved");
static_assert(offsetof(struct wgp_limits_v1, reserved) == 28 && FIELD_SIZE(struct wgp_limits_v1, reserved) == 4, "wgp_limits_v1.reserved moved");
static_assert(sizeof(struct wgp_inner_v1) == 64 && ALIGNOF(struct wgp_inner_v1) == 4, "wgp_inner_v1 is 64 bytes, 4-aligned");
static_assert(offsetof(struct wgp_inner_v1, hdr) == 0 && FIELD_SIZE(struct wgp_inner_v1, hdr) == 16, "wgp_inner_v1.hdr moved");
static_assert(offsetof(struct wgp_inner_v1, local_ipv4) == 16 && FIELD_SIZE(struct wgp_inner_v1, local_ipv4) == 4, "wgp_inner_v1.local_ipv4 moved");
static_assert(offsetof(struct wgp_inner_v1, local_ipv6) == 20 && FIELD_SIZE(struct wgp_inner_v1, local_ipv6) == 16, "wgp_inner_v1.local_ipv6 moved");
static_assert(offsetof(struct wgp_inner_v1, address_flags) == 36 && FIELD_SIZE(struct wgp_inner_v1, address_flags) == 4, "wgp_inner_v1.address_flags moved");
static_assert(offsetof(struct wgp_inner_v1, reserved) == 40 && FIELD_SIZE(struct wgp_inner_v1, reserved) == 24, "wgp_inner_v1.reserved moved");
static_assert(sizeof(struct wgp_event_v1) == 64 && ALIGNOF(struct wgp_event_v1) == 4, "wgp_event_v1 is 64 bytes, 4-aligned");
static_assert(offsetof(struct wgp_event_v1, hdr) == 0 && FIELD_SIZE(struct wgp_event_v1, hdr) == 16, "wgp_event_v1.hdr moved");
static_assert(offsetof(struct wgp_event_v1, kind) == 16 && FIELD_SIZE(struct wgp_event_v1, kind) == 4, "wgp_event_v1.kind moved");
static_assert(offsetof(struct wgp_event_v1, code) == 20 && FIELD_SIZE(struct wgp_event_v1, code) == 4, "wgp_event_v1.code moved");
static_assert(offsetof(struct wgp_event_v1, handle) == 24 && FIELD_SIZE(struct wgp_event_v1, handle) == 8, "wgp_event_v1.handle moved");
static_assert(offsetof(struct wgp_event_v1, accepted_at_ms) == 32 && FIELD_SIZE(struct wgp_event_v1, accepted_at_ms) == 8, "wgp_event_v1.accepted_at_ms moved");
static_assert(offsetof(struct wgp_event_v1, path_generation) == 40 && FIELD_SIZE(struct wgp_event_v1, path_generation) == 8, "wgp_event_v1.path_generation moved");
static_assert(offsetof(struct wgp_event_v1, profile_generation) == 48 && FIELD_SIZE(struct wgp_event_v1, profile_generation) == 8, "wgp_event_v1.profile_generation moved");
static_assert(offsetof(struct wgp_event_v1, actual_u) == 56 && FIELD_SIZE(struct wgp_event_v1, actual_u) == 4, "wgp_event_v1.actual_u moved");
static_assert(offsetof(struct wgp_event_v1, numeric_limit_u) == 60 && FIELD_SIZE(struct wgp_event_v1, numeric_limit_u) == 4, "wgp_event_v1.numeric_limit_u moved");
static_assert(sizeof(struct wgp_result_v1) == 96 && ALIGNOF(struct wgp_result_v1) == 4, "wgp_result_v1 is 96 bytes, 4-aligned");
static_assert(offsetof(struct wgp_result_v1, hdr) == 0 && FIELD_SIZE(struct wgp_result_v1, hdr) == 16, "wgp_result_v1.hdr moved");
static_assert(offsetof(struct wgp_result_v1, kind) == 16 && FIELD_SIZE(struct wgp_result_v1, kind) == 4, "wgp_result_v1.kind moved");
static_assert(offsetof(struct wgp_result_v1, code) == 20 && FIELD_SIZE(struct wgp_result_v1, code) == 4, "wgp_result_v1.code moved");
static_assert(offsetof(struct wgp_result_v1, handle) == 24 && FIELD_SIZE(struct wgp_result_v1, handle) == 8, "wgp_result_v1.handle moved");
static_assert(offsetof(struct wgp_result_v1, path_generation) == 32 && FIELD_SIZE(struct wgp_result_v1, path_generation) == 8, "wgp_result_v1.path_generation moved");
static_assert(offsetof(struct wgp_result_v1, session_generation) == 40 && FIELD_SIZE(struct wgp_result_v1, session_generation) == 8, "wgp_result_v1.session_generation moved");
static_assert(offsetof(struct wgp_result_v1, profile_generation) == 48 && FIELD_SIZE(struct wgp_result_v1, profile_generation) == 8, "wgp_result_v1.profile_generation moved");
static_assert(offsetof(struct wgp_result_v1, evidence_generation) == 56 && FIELD_SIZE(struct wgp_result_v1, evidence_generation) == 8, "wgp_result_v1.evidence_generation moved");
static_assert(offsetof(struct wgp_result_v1, output_len) == 64 && FIELD_SIZE(struct wgp_result_v1, output_len) == 4, "wgp_result_v1.output_len moved");
static_assert(offsetof(struct wgp_result_v1, required_len) == 68 && FIELD_SIZE(struct wgp_result_v1, required_len) == 4, "wgp_result_v1.required_len moved");
static_assert(offsetof(struct wgp_result_v1, allowed_len) == 72 && FIELD_SIZE(struct wgp_result_v1, allowed_len) == 4, "wgp_result_v1.allowed_len moved");
static_assert(offsetof(struct wgp_result_v1, input_consumed) == 76 && FIELD_SIZE(struct wgp_result_v1, input_consumed) == 4, "wgp_result_v1.input_consumed moved");
static_assert(offsetof(struct wgp_result_v1, next_deadline_ms) == 80 && FIELD_SIZE(struct wgp_result_v1, next_deadline_ms) == 8, "wgp_result_v1.next_deadline_ms moved");
static_assert(offsetof(struct wgp_result_v1, event_flags) == 88 && FIELD_SIZE(struct wgp_result_v1, event_flags) == 4, "wgp_result_v1.event_flags moved");
static_assert(offsetof(struct wgp_result_v1, reason) == 92 && FIELD_SIZE(struct wgp_result_v1, reason) == 4, "wgp_result_v1.reason moved");
static_assert(sizeof(struct wgp_status_v1) == 192 && ALIGNOF(struct wgp_status_v1) == 4, "wgp_status_v1 is 192 bytes, 4-aligned");
static_assert(offsetof(struct wgp_status_v1, hdr) == 0 && FIELD_SIZE(struct wgp_status_v1, hdr) == 16, "wgp_status_v1.hdr moved");
static_assert(offsetof(struct wgp_status_v1, state) == 16 && FIELD_SIZE(struct wgp_status_v1, state) == 4, "wgp_status_v1.state moved");
static_assert(offsetof(struct wgp_status_v1, tier) == 20 && FIELD_SIZE(struct wgp_status_v1, tier) == 4, "wgp_status_v1.tier moved");
static_assert(offsetof(struct wgp_status_v1, capability_outcome) == 24 && FIELD_SIZE(struct wgp_status_v1, capability_outcome) == 4, "wgp_status_v1.capability_outcome moved");
static_assert(offsetof(struct wgp_status_v1, reason) == 28 && FIELD_SIZE(struct wgp_status_v1, reason) == 4, "wgp_status_v1.reason moved");
static_assert(offsetof(struct wgp_status_v1, path_generation) == 32 && FIELD_SIZE(struct wgp_status_v1, path_generation) == 8, "wgp_status_v1.path_generation moved");
static_assert(offsetof(struct wgp_status_v1, session_generation) == 40 && FIELD_SIZE(struct wgp_status_v1, session_generation) == 8, "wgp_status_v1.session_generation moved");
static_assert(offsetof(struct wgp_status_v1, profile_generation) == 48 && FIELD_SIZE(struct wgp_status_v1, profile_generation) == 8, "wgp_status_v1.profile_generation moved");
static_assert(offsetof(struct wgp_status_v1, evidence_generation) == 56 && FIELD_SIZE(struct wgp_status_v1, evidence_generation) == 8, "wgp_status_v1.evidence_generation moved");
static_assert(offsetof(struct wgp_status_v1, operational_u) == 64 && FIELD_SIZE(struct wgp_status_v1, operational_u) == 4, "wgp_status_v1.operational_u moved");
static_assert(offsetof(struct wgp_status_v1, configured_u) == 68 && FIELD_SIZE(struct wgp_status_v1, configured_u) == 4, "wgp_status_v1.configured_u moved");
static_assert(offsetof(struct wgp_status_v1, hinted_u) == 72 && FIELD_SIZE(struct wgp_status_v1, hinted_u) == 4, "wgp_status_v1.hinted_u moved");
static_assert(offsetof(struct wgp_status_v1, confirmed_u) == 76 && FIELD_SIZE(struct wgp_status_v1, confirmed_u) == 4, "wgp_status_v1.confirmed_u moved");
static_assert(offsetof(struct wgp_status_v1, inner_mps) == 80 && FIELD_SIZE(struct wgp_status_v1, inner_mps) == 4, "wgp_status_v1.inner_mps moved");
static_assert(offsetof(struct wgp_status_v1, upper_u) == 84 && FIELD_SIZE(struct wgp_status_v1, upper_u) == 4, "wgp_status_v1.upper_u moved");
static_assert(offsetof(struct wgp_status_v1, confirmation_age_ms) == 88 && FIELD_SIZE(struct wgp_status_v1, confirmation_age_ms) == 8, "wgp_status_v1.confirmation_age_ms moved");
static_assert(offsetof(struct wgp_status_v1, next_deadline_ms) == 96 && FIELD_SIZE(struct wgp_status_v1, next_deadline_ms) == 8, "wgp_status_v1.next_deadline_ms moved");
static_assert(offsetof(struct wgp_status_v1, value_flags) == 104 && FIELD_SIZE(struct wgp_status_v1, value_flags) == 4, "wgp_status_v1.value_flags moved");
static_assert(offsetof(struct wgp_status_v1, attempts) == 108 && FIELD_SIZE(struct wgp_status_v1, attempts) == 4, "wgp_status_v1.attempts moved");
static_assert(offsetof(struct wgp_status_v1, queued_inner_bytes) == 112 && FIELD_SIZE(struct wgp_status_v1, queued_inner_bytes) == 4, "wgp_status_v1.queued_inner_bytes moved");
static_assert(offsetof(struct wgp_status_v1, pending_count) == 116 && FIELD_SIZE(struct wgp_status_v1, pending_count) == 4, "wgp_status_v1.pending_count moved");
static_assert(offsetof(struct wgp_status_v1, confirmation_due_ms) == 120 && FIELD_SIZE(struct wgp_status_v1, confirmation_due_ms) == 8, "wgp_status_v1.confirmation_due_ms moved");
static_assert(offsetof(struct wgp_status_v1, evidence_expiry_ms) == 128 && FIELD_SIZE(struct wgp_status_v1, evidence_expiry_ms) == 8, "wgp_status_v1.evidence_expiry_ms moved");
static_assert(offsetof(struct wgp_status_v1, activation_deadline_ms) == 136 && FIELD_SIZE(struct wgp_status_v1, activation_deadline_ms) == 8, "wgp_status_v1.activation_deadline_ms moved");
static_assert(offsetof(struct wgp_status_v1, readiness_deadline_ms) == 144 && FIELD_SIZE(struct wgp_status_v1, readiness_deadline_ms) == 8, "wgp_status_v1.readiness_deadline_ms moved");
static_assert(offsetof(struct wgp_status_v1, evidence_scope) == 152 && FIELD_SIZE(struct wgp_status_v1, evidence_scope) == 4, "wgp_status_v1.evidence_scope moved");
static_assert(offsetof(struct wgp_status_v1, upper_provenance) == 156 && FIELD_SIZE(struct wgp_status_v1, upper_provenance) == 4, "wgp_status_v1.upper_provenance moved");
static_assert(offsetof(struct wgp_status_v1, operational_provenance) == 160 && FIELD_SIZE(struct wgp_status_v1, operational_provenance) == 4, "wgp_status_v1.operational_provenance moved");
static_assert(offsetof(struct wgp_status_v1, observed_u) == 164 && FIELD_SIZE(struct wgp_status_v1, observed_u) == 4, "wgp_status_v1.observed_u moved");
static_assert(offsetof(struct wgp_status_v1, outstanding_outputs) == 168 && FIELD_SIZE(struct wgp_status_v1, outstanding_outputs) == 4, "wgp_status_v1.outstanding_outputs moved");
static_assert(offsetof(struct wgp_status_v1, inbound_base_seen) == 172 && FIELD_SIZE(struct wgp_status_v1, inbound_base_seen) == 4, "wgp_status_v1.inbound_base_seen moved");
static_assert(offsetof(struct wgp_status_v1, reserved) == 176 && FIELD_SIZE(struct wgp_status_v1, reserved) == 16, "wgp_status_v1.reserved moved");
static_assert(sizeof(struct wgp_update_v1) == 48 && ALIGNOF(struct wgp_update_v1) == 4, "wgp_update_v1 is 48 bytes, 4-aligned");
static_assert(offsetof(struct wgp_update_v1, hdr) == 0 && FIELD_SIZE(struct wgp_update_v1, hdr) == 16, "wgp_update_v1.hdr moved");
static_assert(offsetof(struct wgp_update_v1, update_mask) == 16 && FIELD_SIZE(struct wgp_update_v1, update_mask) == 4, "wgp_update_v1.update_mask moved");
static_assert(offsetof(struct wgp_update_v1, content_padding_mtu) == 20 && FIELD_SIZE(struct wgp_update_v1, content_padding_mtu) == 4, "wgp_update_v1.content_padding_mtu moved");
static_assert(offsetof(struct wgp_update_v1, keepalive_low) == 24 && FIELD_SIZE(struct wgp_update_v1, keepalive_low) == 4, "wgp_update_v1.keepalive_low moved");
static_assert(offsetof(struct wgp_update_v1, keepalive_high) == 28 && FIELD_SIZE(struct wgp_update_v1, keepalive_high) == 4, "wgp_update_v1.keepalive_high moved");
static_assert(offsetof(struct wgp_update_v1, new_profile_generation) == 32 && FIELD_SIZE(struct wgp_update_v1, new_profile_generation) == 8, "wgp_update_v1.new_profile_generation moved");
static_assert(offsetof(struct wgp_update_v1, reserved) == 40 && FIELD_SIZE(struct wgp_update_v1, reserved) == 8, "wgp_update_v1.reserved moved");

// Version 2: the literals of the secondary contract's section 13.2 tables, which
// `pmtu_ffi_v2_layout_is_pinned` asserts independently on the Rust side.
static_assert(WGP_ABI_VERSION == 1 && WGP_ABI_VERSION_2 == 2, "two record ABIs");
static_assert(WGP_HOST_TARGET_ROUTED == 8 && WGP_HINT_HOST_REPORTS == 1 && WGP_QUOTE_UDP_PAYLOAD == 1, "v2 feature bits");
static_assert(WGP_SEC_UPDATE_TARGET == 1 && WGP_SEC_UPDATE_CREDENTIAL == 2 && WGP_SEC_DISABLE == 4, "v2 update masks");
static_assert(WGP_EV_SECONDARY_OUTPUT == 512 && WGP_EV_SECONDARY_CONSUMED == 1024, "v2 event flags");
static_assert(sizeof(struct wgp_config_v2) == 120 && ALIGNOF(struct wgp_config_v2) == 4, "wgp_config_v2 is 120 bytes, 4-aligned");
static_assert(offsetof(struct wgp_config_v2, hdr) == 0 && FIELD_SIZE(struct wgp_config_v2, hdr) == 16, "wgp_config_v2.hdr moved");
static_assert(offsetof(struct wgp_config_v2, policy) == 16 && FIELD_SIZE(struct wgp_config_v2, policy) == 4, "wgp_config_v2.policy moved");
static_assert(offsetof(struct wgp_config_v2, family) == 20 && FIELD_SIZE(struct wgp_config_v2, family) == 4, "wgp_config_v2.family moved");
static_assert(offsetof(struct wgp_config_v2, base_u) == 24 && FIELD_SIZE(struct wgp_config_v2, base_u) == 4, "wgp_config_v2.base_u moved");
static_assert(offsetof(struct wgp_config_v2, floor_u) == 28 && FIELD_SIZE(struct wgp_config_v2, floor_u) == 4, "wgp_config_v2.floor_u moved");
static_assert(offsetof(struct wgp_config_v2, maximum_u) == 32 && FIELD_SIZE(struct wgp_config_v2, maximum_u) == 4, "wgp_config_v2.maximum_u moved");
static_assert(offsetof(struct wgp_config_v2, fallback_u) == 36 && FIELD_SIZE(struct wgp_config_v2, fallback_u) == 4, "wgp_config_v2.fallback_u moved");
static_assert(offsetof(struct wgp_config_v2, bootstrap_u) == 40 && FIELD_SIZE(struct wgp_config_v2, bootstrap_u) == 4, "wgp_config_v2.bootstrap_u moved");
static_assert(offsetof(struct wgp_config_v2, receive_max_u) == 44 && FIELD_SIZE(struct wgp_config_v2, receive_max_u) == 4, "wgp_config_v2.receive_max_u moved");
static_assert(offsetof(struct wgp_config_v2, host_features) == 48 && FIELD_SIZE(struct wgp_config_v2, host_features) == 4, "wgp_config_v2.host_features moved");
static_assert(offsetof(struct wgp_config_v2, profile_id) == 52 && FIELD_SIZE(struct wgp_config_v2, profile_id) == 4, "wgp_config_v2.profile_id moved");
static_assert(offsetof(struct wgp_config_v2, secondary_tier) == 56 && FIELD_SIZE(struct wgp_config_v2, secondary_tier) == 4, "wgp_config_v2.secondary_tier moved");
static_assert(offsetof(struct wgp_config_v2, secondary_scope) == 60 && FIELD_SIZE(struct wgp_config_v2, secondary_scope) == 4, "wgp_config_v2.secondary_scope moved");
static_assert(offsetof(struct wgp_config_v2, inner_family) == 64 && FIELD_SIZE(struct wgp_config_v2, inner_family) == 4, "wgp_config_v2.inner_family moved");
static_assert(offsetof(struct wgp_config_v2, target_port) == 68 && FIELD_SIZE(struct wgp_config_v2, target_port) == 4, "wgp_config_v2.target_port moved");
static_assert(offsetof(struct wgp_config_v2, target_address) == 72 && FIELD_SIZE(struct wgp_config_v2, target_address) == 16, "wgp_config_v2.target_address moved");
static_assert(offsetof(struct wgp_config_v2, source_address) == 88 && FIELD_SIZE(struct wgp_config_v2, source_address) == 16, "wgp_config_v2.source_address moved");
static_assert(offsetof(struct wgp_config_v2, hint_features) == 104 && FIELD_SIZE(struct wgp_config_v2, hint_features) == 4, "wgp_config_v2.hint_features moved");
static_assert(offsetof(struct wgp_config_v2, reserved) == 108 && FIELD_SIZE(struct wgp_config_v2, reserved) == 12, "wgp_config_v2.reserved moved");
static_assert(sizeof(struct wgp_credential_v2) == 64 && ALIGNOF(struct wgp_credential_v2) == 4, "wgp_credential_v2 is 64 bytes, 4-aligned");
static_assert(offsetof(struct wgp_credential_v2, hdr) == 0 && FIELD_SIZE(struct wgp_credential_v2, hdr) == 16, "wgp_credential_v2.hdr moved");
static_assert(offsetof(struct wgp_credential_v2, key_id) == 16 && FIELD_SIZE(struct wgp_credential_v2, key_id) == 4, "wgp_credential_v2.key_id moved");
static_assert(offsetof(struct wgp_credential_v2, reserved0) == 20 && FIELD_SIZE(struct wgp_credential_v2, reserved0) == 4, "wgp_credential_v2.reserved0 moved");
static_assert(offsetof(struct wgp_credential_v2, secret) == 24 && FIELD_SIZE(struct wgp_credential_v2, secret) == 32, "wgp_credential_v2.secret moved");
static_assert(offsetof(struct wgp_credential_v2, reserved) == 56 && FIELD_SIZE(struct wgp_credential_v2, reserved) == 8, "wgp_credential_v2.reserved moved");
static_assert(sizeof(struct wgp_secondary_v2) == 80 && ALIGNOF(struct wgp_secondary_v2) == 4, "wgp_secondary_v2 is 80 bytes, 4-aligned");
static_assert(offsetof(struct wgp_secondary_v2, hdr) == 0 && FIELD_SIZE(struct wgp_secondary_v2, hdr) == 16, "wgp_secondary_v2.hdr moved");
static_assert(offsetof(struct wgp_secondary_v2, update_mask) == 16 && FIELD_SIZE(struct wgp_secondary_v2, update_mask) == 4, "wgp_secondary_v2.update_mask moved");
static_assert(offsetof(struct wgp_secondary_v2, secondary_tier) == 20 && FIELD_SIZE(struct wgp_secondary_v2, secondary_tier) == 4, "wgp_secondary_v2.secondary_tier moved");
static_assert(offsetof(struct wgp_secondary_v2, secondary_scope) == 24 && FIELD_SIZE(struct wgp_secondary_v2, secondary_scope) == 4, "wgp_secondary_v2.secondary_scope moved");
static_assert(offsetof(struct wgp_secondary_v2, inner_family) == 28 && FIELD_SIZE(struct wgp_secondary_v2, inner_family) == 4, "wgp_secondary_v2.inner_family moved");
static_assert(offsetof(struct wgp_secondary_v2, target_port) == 32 && FIELD_SIZE(struct wgp_secondary_v2, target_port) == 4, "wgp_secondary_v2.target_port moved");
static_assert(offsetof(struct wgp_secondary_v2, target_address) == 36 && FIELD_SIZE(struct wgp_secondary_v2, target_address) == 16, "wgp_secondary_v2.target_address moved");
static_assert(offsetof(struct wgp_secondary_v2, source_address) == 52 && FIELD_SIZE(struct wgp_secondary_v2, source_address) == 16, "wgp_secondary_v2.source_address moved");
static_assert(offsetof(struct wgp_secondary_v2, reserved) == 68 && FIELD_SIZE(struct wgp_secondary_v2, reserved) == 12, "wgp_secondary_v2.reserved moved");
static_assert(sizeof(struct wgp_hint_v2) == 96 && ALIGNOF(struct wgp_hint_v2) == 4, "wgp_hint_v2 is 96 bytes, 4-aligned");
static_assert(offsetof(struct wgp_hint_v2, hdr) == 0 && FIELD_SIZE(struct wgp_hint_v2, hdr) == 16, "wgp_hint_v2.hdr moved");
static_assert(offsetof(struct wgp_hint_v2, origin) == 16 && FIELD_SIZE(struct wgp_hint_v2, origin) == 4, "wgp_hint_v2.origin moved");
static_assert(offsetof(struct wgp_hint_v2, icmp_type) == 20 && FIELD_SIZE(struct wgp_hint_v2, icmp_type) == 4, "wgp_hint_v2.icmp_type moved");
static_assert(offsetof(struct wgp_hint_v2, icmp_code) == 24 && FIELD_SIZE(struct wgp_hint_v2, icmp_code) == 4, "wgp_hint_v2.icmp_code moved");
static_assert(offsetof(struct wgp_hint_v2, kind) == 28 && FIELD_SIZE(struct wgp_hint_v2, kind) == 4, "wgp_hint_v2.kind moved");
static_assert(offsetof(struct wgp_hint_v2, mtu) == 32 && FIELD_SIZE(struct wgp_hint_v2, mtu) == 4, "wgp_hint_v2.mtu moved");
static_assert(offsetof(struct wgp_hint_v2, path_generation) == 36 && FIELD_SIZE(struct wgp_hint_v2, path_generation) == 8, "wgp_hint_v2.path_generation moved");
static_assert(offsetof(struct wgp_hint_v2, received_at_ms) == 44 && FIELD_SIZE(struct wgp_hint_v2, received_at_ms) == 8, "wgp_hint_v2.received_at_ms moved");
static_assert(offsetof(struct wgp_hint_v2, dst_family) == 52 && FIELD_SIZE(struct wgp_hint_v2, dst_family) == 4, "wgp_hint_v2.dst_family moved");
static_assert(offsetof(struct wgp_hint_v2, dst_port) == 56 && FIELD_SIZE(struct wgp_hint_v2, dst_port) == 4, "wgp_hint_v2.dst_port moved");
static_assert(offsetof(struct wgp_hint_v2, dst_address) == 60 && FIELD_SIZE(struct wgp_hint_v2, dst_address) == 16, "wgp_hint_v2.dst_address moved");
static_assert(offsetof(struct wgp_hint_v2, quote_flags) == 76 && FIELD_SIZE(struct wgp_hint_v2, quote_flags) == 4, "wgp_hint_v2.quote_flags moved");
static_assert(offsetof(struct wgp_hint_v2, reserved) == 80 && FIELD_SIZE(struct wgp_hint_v2, reserved) == 16, "wgp_hint_v2.reserved moved");
static_assert(sizeof(struct wgp_result_v2) == 112 && ALIGNOF(struct wgp_result_v2) == 4, "wgp_result_v2 is 112 bytes, 4-aligned");
static_assert(offsetof(struct wgp_result_v2, hdr) == 0 && FIELD_SIZE(struct wgp_result_v2, hdr) == 16, "wgp_result_v2.hdr moved");
static_assert(offsetof(struct wgp_result_v2, kind) == 16 && FIELD_SIZE(struct wgp_result_v2, kind) == 4, "wgp_result_v2.kind moved");
static_assert(offsetof(struct wgp_result_v2, code) == 20 && FIELD_SIZE(struct wgp_result_v2, code) == 4, "wgp_result_v2.code moved");
static_assert(offsetof(struct wgp_result_v2, handle) == 24 && FIELD_SIZE(struct wgp_result_v2, handle) == 8, "wgp_result_v2.handle moved");
static_assert(offsetof(struct wgp_result_v2, path_generation) == 32 && FIELD_SIZE(struct wgp_result_v2, path_generation) == 8, "wgp_result_v2.path_generation moved");
static_assert(offsetof(struct wgp_result_v2, session_generation) == 40 && FIELD_SIZE(struct wgp_result_v2, session_generation) == 8, "wgp_result_v2.session_generation moved");
static_assert(offsetof(struct wgp_result_v2, profile_generation) == 48 && FIELD_SIZE(struct wgp_result_v2, profile_generation) == 8, "wgp_result_v2.profile_generation moved");
static_assert(offsetof(struct wgp_result_v2, evidence_generation) == 56 && FIELD_SIZE(struct wgp_result_v2, evidence_generation) == 8, "wgp_result_v2.evidence_generation moved");
static_assert(offsetof(struct wgp_result_v2, output_len) == 64 && FIELD_SIZE(struct wgp_result_v2, output_len) == 4, "wgp_result_v2.output_len moved");
static_assert(offsetof(struct wgp_result_v2, required_len) == 68 && FIELD_SIZE(struct wgp_result_v2, required_len) == 4, "wgp_result_v2.required_len moved");
static_assert(offsetof(struct wgp_result_v2, allowed_len) == 72 && FIELD_SIZE(struct wgp_result_v2, allowed_len) == 4, "wgp_result_v2.allowed_len moved");
static_assert(offsetof(struct wgp_result_v2, input_consumed) == 76 && FIELD_SIZE(struct wgp_result_v2, input_consumed) == 4, "wgp_result_v2.input_consumed moved");
static_assert(offsetof(struct wgp_result_v2, next_deadline_ms) == 80 && FIELD_SIZE(struct wgp_result_v2, next_deadline_ms) == 8, "wgp_result_v2.next_deadline_ms moved");
static_assert(offsetof(struct wgp_result_v2, event_flags) == 88 && FIELD_SIZE(struct wgp_result_v2, event_flags) == 4, "wgp_result_v2.event_flags moved");
static_assert(offsetof(struct wgp_result_v2, reason) == 92 && FIELD_SIZE(struct wgp_result_v2, reason) == 4, "wgp_result_v2.reason moved");
static_assert(offsetof(struct wgp_result_v2, secondary_disposition) == 96 && FIELD_SIZE(struct wgp_result_v2, secondary_disposition) == 4, "wgp_result_v2.secondary_disposition moved");
static_assert(offsetof(struct wgp_result_v2, reserved) == 100 && FIELD_SIZE(struct wgp_result_v2, reserved) == 12, "wgp_result_v2.reserved moved");
static_assert(sizeof(struct wgp_status_v2) == 272 && ALIGNOF(struct wgp_status_v2) == 4, "wgp_status_v2 is 272 bytes, 4-aligned");
static_assert(offsetof(struct wgp_status_v2, hdr) == 0 && FIELD_SIZE(struct wgp_status_v2, hdr) == 16, "wgp_status_v2.hdr moved");
static_assert(offsetof(struct wgp_status_v2, state) == 16 && FIELD_SIZE(struct wgp_status_v2, state) == 4, "wgp_status_v2.state moved");
static_assert(offsetof(struct wgp_status_v2, tier) == 20 && FIELD_SIZE(struct wgp_status_v2, tier) == 4, "wgp_status_v2.tier moved");
static_assert(offsetof(struct wgp_status_v2, capability_outcome) == 24 && FIELD_SIZE(struct wgp_status_v2, capability_outcome) == 4, "wgp_status_v2.capability_outcome moved");
static_assert(offsetof(struct wgp_status_v2, reason) == 28 && FIELD_SIZE(struct wgp_status_v2, reason) == 4, "wgp_status_v2.reason moved");
static_assert(offsetof(struct wgp_status_v2, path_generation) == 32 && FIELD_SIZE(struct wgp_status_v2, path_generation) == 8, "wgp_status_v2.path_generation moved");
static_assert(offsetof(struct wgp_status_v2, session_generation) == 40 && FIELD_SIZE(struct wgp_status_v2, session_generation) == 8, "wgp_status_v2.session_generation moved");
static_assert(offsetof(struct wgp_status_v2, profile_generation) == 48 && FIELD_SIZE(struct wgp_status_v2, profile_generation) == 8, "wgp_status_v2.profile_generation moved");
static_assert(offsetof(struct wgp_status_v2, evidence_generation) == 56 && FIELD_SIZE(struct wgp_status_v2, evidence_generation) == 8, "wgp_status_v2.evidence_generation moved");
static_assert(offsetof(struct wgp_status_v2, operational_u) == 64 && FIELD_SIZE(struct wgp_status_v2, operational_u) == 4, "wgp_status_v2.operational_u moved");
static_assert(offsetof(struct wgp_status_v2, configured_u) == 68 && FIELD_SIZE(struct wgp_status_v2, configured_u) == 4, "wgp_status_v2.configured_u moved");
static_assert(offsetof(struct wgp_status_v2, hinted_u) == 72 && FIELD_SIZE(struct wgp_status_v2, hinted_u) == 4, "wgp_status_v2.hinted_u moved");
static_assert(offsetof(struct wgp_status_v2, confirmed_u) == 76 && FIELD_SIZE(struct wgp_status_v2, confirmed_u) == 4, "wgp_status_v2.confirmed_u moved");
static_assert(offsetof(struct wgp_status_v2, inner_mps) == 80 && FIELD_SIZE(struct wgp_status_v2, inner_mps) == 4, "wgp_status_v2.inner_mps moved");
static_assert(offsetof(struct wgp_status_v2, upper_u) == 84 && FIELD_SIZE(struct wgp_status_v2, upper_u) == 4, "wgp_status_v2.upper_u moved");
static_assert(offsetof(struct wgp_status_v2, confirmation_age_ms) == 88 && FIELD_SIZE(struct wgp_status_v2, confirmation_age_ms) == 8, "wgp_status_v2.confirmation_age_ms moved");
static_assert(offsetof(struct wgp_status_v2, next_deadline_ms) == 96 && FIELD_SIZE(struct wgp_status_v2, next_deadline_ms) == 8, "wgp_status_v2.next_deadline_ms moved");
static_assert(offsetof(struct wgp_status_v2, value_flags) == 104 && FIELD_SIZE(struct wgp_status_v2, value_flags) == 4, "wgp_status_v2.value_flags moved");
static_assert(offsetof(struct wgp_status_v2, attempts) == 108 && FIELD_SIZE(struct wgp_status_v2, attempts) == 4, "wgp_status_v2.attempts moved");
static_assert(offsetof(struct wgp_status_v2, queued_inner_bytes) == 112 && FIELD_SIZE(struct wgp_status_v2, queued_inner_bytes) == 4, "wgp_status_v2.queued_inner_bytes moved");
static_assert(offsetof(struct wgp_status_v2, pending_count) == 116 && FIELD_SIZE(struct wgp_status_v2, pending_count) == 4, "wgp_status_v2.pending_count moved");
static_assert(offsetof(struct wgp_status_v2, confirmation_due_ms) == 120 && FIELD_SIZE(struct wgp_status_v2, confirmation_due_ms) == 8, "wgp_status_v2.confirmation_due_ms moved");
static_assert(offsetof(struct wgp_status_v2, evidence_expiry_ms) == 128 && FIELD_SIZE(struct wgp_status_v2, evidence_expiry_ms) == 8, "wgp_status_v2.evidence_expiry_ms moved");
static_assert(offsetof(struct wgp_status_v2, activation_deadline_ms) == 136 && FIELD_SIZE(struct wgp_status_v2, activation_deadline_ms) == 8, "wgp_status_v2.activation_deadline_ms moved");
static_assert(offsetof(struct wgp_status_v2, readiness_deadline_ms) == 144 && FIELD_SIZE(struct wgp_status_v2, readiness_deadline_ms) == 8, "wgp_status_v2.readiness_deadline_ms moved");
static_assert(offsetof(struct wgp_status_v2, evidence_scope) == 152 && FIELD_SIZE(struct wgp_status_v2, evidence_scope) == 4, "wgp_status_v2.evidence_scope moved");
static_assert(offsetof(struct wgp_status_v2, upper_provenance) == 156 && FIELD_SIZE(struct wgp_status_v2, upper_provenance) == 4, "wgp_status_v2.upper_provenance moved");
static_assert(offsetof(struct wgp_status_v2, operational_provenance) == 160 && FIELD_SIZE(struct wgp_status_v2, operational_provenance) == 4, "wgp_status_v2.operational_provenance moved");
static_assert(offsetof(struct wgp_status_v2, observed_u) == 164 && FIELD_SIZE(struct wgp_status_v2, observed_u) == 4, "wgp_status_v2.observed_u moved");
static_assert(offsetof(struct wgp_status_v2, outstanding_outputs) == 168 && FIELD_SIZE(struct wgp_status_v2, outstanding_outputs) == 4, "wgp_status_v2.outstanding_outputs moved");
static_assert(offsetof(struct wgp_status_v2, inbound_base_seen) == 172 && FIELD_SIZE(struct wgp_status_v2, inbound_base_seen) == 4, "wgp_status_v2.inbound_base_seen moved");
static_assert(offsetof(struct wgp_status_v2, reserved0) == 176 && FIELD_SIZE(struct wgp_status_v2, reserved0) == 16, "wgp_status_v2.reserved0 moved");
static_assert(offsetof(struct wgp_status_v2, secondary_outcome) == 192 && FIELD_SIZE(struct wgp_status_v2, secondary_outcome) == 4, "wgp_status_v2.secondary_outcome moved");
static_assert(offsetof(struct wgp_status_v2, rr_upper_u) == 196 && FIELD_SIZE(struct wgp_status_v2, rr_upper_u) == 4, "wgp_status_v2.rr_upper_u moved");
static_assert(offsetof(struct wgp_status_v2, local_bound_u) == 200 && FIELD_SIZE(struct wgp_status_v2, local_bound_u) == 4, "wgp_status_v2.local_bound_u moved");
static_assert(offsetof(struct wgp_status_v2, os_hint_u) == 204 && FIELD_SIZE(struct wgp_status_v2, os_hint_u) == 4, "wgp_status_v2.os_hint_u moved");
static_assert(offsetof(struct wgp_status_v2, os_hint_grade) == 208 && FIELD_SIZE(struct wgp_status_v2, os_hint_grade) == 4, "wgp_status_v2.os_hint_grade moved");
static_assert(offsetof(struct wgp_status_v2, value_flags2) == 212 && FIELD_SIZE(struct wgp_status_v2, value_flags2) == 4, "wgp_status_v2.value_flags2 moved");
static_assert(offsetof(struct wgp_status_v2, os_hint_age_ms) == 216 && FIELD_SIZE(struct wgp_status_v2, os_hint_age_ms) == 8, "wgp_status_v2.os_hint_age_ms moved");
static_assert(offsetof(struct wgp_status_v2, secondary_generation) == 224 && FIELD_SIZE(struct wgp_status_v2, secondary_generation) == 8, "wgp_status_v2.secondary_generation moved");
static_assert(offsetof(struct wgp_status_v2, reverse_envelope_u) == 232 && FIELD_SIZE(struct wgp_status_v2, reverse_envelope_u) == 4, "wgp_status_v2.reverse_envelope_u moved");
static_assert(offsetof(struct wgp_status_v2, hints_applied) == 236 && FIELD_SIZE(struct wgp_status_v2, hints_applied) == 4, "wgp_status_v2.hints_applied moved");
static_assert(offsetof(struct wgp_status_v2, hints_ignored) == 240 && FIELD_SIZE(struct wgp_status_v2, hints_ignored) == 4, "wgp_status_v2.hints_ignored moved");
static_assert(offsetof(struct wgp_status_v2, claimed_unmatched) == 244 && FIELD_SIZE(struct wgp_status_v2, claimed_unmatched) == 4, "wgp_status_v2.claimed_unmatched moved");
static_assert(offsetof(struct wgp_status_v2, secondary_scope_asserted) == 248 && FIELD_SIZE(struct wgp_status_v2, secondary_scope_asserted) == 4, "wgp_status_v2.secondary_scope_asserted moved");
static_assert(offsetof(struct wgp_status_v2, search_bound_u) == 252 && FIELD_SIZE(struct wgp_status_v2, search_bound_u) == 4, "wgp_status_v2.search_bound_u moved");
static_assert(offsetof(struct wgp_status_v2, l_hint_cap_u) == 256 && FIELD_SIZE(struct wgp_status_v2, l_hint_cap_u) == 4, "wgp_status_v2.l_hint_cap_u moved");
static_assert(offsetof(struct wgp_status_v2, reserved) == 260 && FIELD_SIZE(struct wgp_status_v2, reserved) == 12, "wgp_status_v2.reserved moved");

static int32_t (*const check_pmtu_create)(const struct wireguard_tunnel *, const struct wgp_config_v1 *,
                                          const struct wgp_path_v1 *, struct wgp_u64,
                                          wireguard_pmtu_v1 **) = wireguard_pmtu_create_v1;
static int32_t (*const check_pmtu_path)(wireguard_pmtu_v1 *, const struct wgp_path_v1 *,
                                        struct wgp_u64) = wireguard_pmtu_path_v1;
static int32_t (*const check_pmtu_update)(wireguard_pmtu_v1 *, const struct wgp_update_v1 *,
                                          struct wgp_u64) = wireguard_pmtu_update_v1;
static int32_t (*const check_pmtu_write)(wireguard_pmtu_v1 *, const uint8_t *, uint32_t,
                                         const struct wgp_inner_v1 *, const struct wgp_limits_v1 *,
                                         struct wgp_u64, uint8_t *, uint32_t,
                                         struct wgp_result_v1 *) = wireguard_pmtu_write_v1;
static int32_t (*const check_pmtu_read)(wireguard_pmtu_v1 *, const uint8_t *, uint32_t,
                                        const struct wgp_rx_v1 *, const struct wgp_limits_v1 *,
                                        struct wgp_u64, uint8_t *, uint32_t,
                                        struct wgp_result_v1 *) = wireguard_pmtu_read_v1;
static int32_t (*const check_pmtu_poll)(wireguard_pmtu_v1 *, const struct wgp_limits_v1 *,
                                        struct wgp_u64, uint8_t *, uint32_t,
                                        struct wgp_result_v1 *) = wireguard_pmtu_poll_v1;
static int32_t (*const check_pmtu_event)(wireguard_pmtu_v1 *, const struct wgp_event_v1 *,
                                         struct wgp_u64) = wireguard_pmtu_event_v1;
static int32_t (*const check_pmtu_status)(wireguard_pmtu_v1 *, struct wgp_u64,
                                          struct wgp_status_v1 *) = wireguard_pmtu_status_v1;
static void (*const check_pmtu_destroy)(wireguard_pmtu_v1 *) = wireguard_pmtu_destroy_v1;

static int32_t (*const check_pmtu_create_v2)(const struct wireguard_tunnel *, const struct wgp_config_v2 *,
                                             const struct wgp_credential_v2 *, const struct wgp_path_v1 *,
                                             struct wgp_u64, wireguard_pmtu_v1 **) = wireguard_pmtu_create_v2;
static int32_t (*const check_pmtu_write_v2)(wireguard_pmtu_v1 *, const uint8_t *, uint32_t,
                                            const struct wgp_inner_v1 *, const struct wgp_limits_v1 *,
                                            struct wgp_u64, uint8_t *, uint32_t,
                                            struct wgp_result_v2 *) = wireguard_pmtu_write_v2;
static int32_t (*const check_pmtu_read_v2)(wireguard_pmtu_v1 *, const uint8_t *, uint32_t,
                                           const struct wgp_rx_v1 *, const struct wgp_limits_v1 *,
                                           struct wgp_u64, uint8_t *, uint32_t,
                                           struct wgp_result_v2 *) = wireguard_pmtu_read_v2;
static int32_t (*const check_pmtu_poll_v2)(wireguard_pmtu_v1 *, const struct wgp_limits_v1 *,
                                           struct wgp_u64, uint8_t *, uint32_t,
                                           struct wgp_result_v2 *) = wireguard_pmtu_poll_v2;
static int32_t (*const check_pmtu_status_v2)(wireguard_pmtu_v1 *, struct wgp_u64,
                                             struct wgp_status_v2 *) = wireguard_pmtu_status_v2;
static int32_t (*const check_pmtu_secondary_v2)(wireguard_pmtu_v1 *, const struct wgp_secondary_v2 *,
                                                const struct wgp_credential_v2 *,
                                                struct wgp_u64) = wireguard_pmtu_secondary_v2;
static int32_t (*const check_pmtu_hint_v2)(wireguard_pmtu_v1 *, const struct wgp_hint_v2 *,
                                           const uint8_t *, uint32_t, struct wgp_u64) = wireguard_pmtu_hint_v2;

extern "C" const void *wg_ffi_cpp_check_pmtu_anchor(int which);
const void *wg_ffi_cpp_check_pmtu_anchor(int which)
{
    switch (which) {
    case 0:
        return (const void *)&check_pmtu_create;
    case 1:
        return (const void *)&check_pmtu_path;
    case 2:
        return (const void *)&check_pmtu_update;
    case 3:
        return (const void *)&check_pmtu_write;
    case 4:
        return (const void *)&check_pmtu_read;
    case 5:
        return (const void *)&check_pmtu_poll;
    case 6:
        return (const void *)&check_pmtu_event;
    case 7:
        return (const void *)&check_pmtu_status;
    case 8:
        return (const void *)&check_pmtu_create_v2;
    case 9:
        return (const void *)&check_pmtu_write_v2;
    case 10:
        return (const void *)&check_pmtu_read_v2;
    case 11:
        return (const void *)&check_pmtu_poll_v2;
    case 12:
        return (const void *)&check_pmtu_status_v2;
    case 13:
        return (const void *)&check_pmtu_secondary_v2;
    case 14:
        return (const void *)&check_pmtu_hint_v2;
    default:
        return (const void *)&check_pmtu_destroy;
    }
}
