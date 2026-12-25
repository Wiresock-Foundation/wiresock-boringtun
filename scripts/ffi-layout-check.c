// Copyright (c) 2024-2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
//
// Compile-time check that wireguard_ffi.h declares the ABI the Rust side
// implements.
//
// The header is hand-written -- there is no cbindgen -- so the C and Rust
// declarations can only drift apart silently, and a layout disagreement is not
// a build failure in either language. It is a caller's `reject_after_time`
// arriving as somebody else's field.
//
// The numbers below are the same literals `ffi::tests::awg_params_layout_is_pinned`
// asserts on the Rust side. Neither set is derived from the other, which is the
// point: the two declarations are checked against one shared, written-down
// answer rather than against each other.
//
// Built by CI for both 32- and 64-bit targets. `size` is the ABI's
// forward-compatibility anchor, so a struct whose size differed between them
// would make the versioning rule meaningless -- hence no pointer and no
// sub-word member anywhere in it.
//
// Nothing here runs; every check is a static assertion.

// The header comes FIRST and pulls its own dependencies, which is half the
// check: a client translation unit that includes wireguard_ffi.h before
// anything else must compile. Including <stddef.h> ahead of it -- as this file
// originally did -- silently supplied the size_t that the header itself was
// failing to declare, so the one job that compiles the header was structurally
// blind to whether the header stands alone.
#include "../boringtun/src/wireguard_ffi.h"

#include <stddef.h>

// C11 or newer only. There was a C99 fallback here that could not work: `##`
// suppresses expansion of its operands, so `wg_static_assert_##__LINE__##_t`
// pastes the literal identifier `wg_static_assert___LINE___t` for every
// assertion rather than one per line, and the second typedef of that name is a
// constraint violation. It also dropped `msg` entirely, so the message was not
// "in the type name" as its comment claimed. Every one of the assertions below
// would have failed, independently of whether the ABI was correct -- a check
// that cries wolf is worse than no check. An explicit #error says what is
// needed instead of pretending to cope.
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L
#error "ffi-layout-check.c requires C11 for _Static_assert; build with -std=c11 (MSVC: /std:c11)"
#endif

#define WG_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)

// The nested range, inside and out. `sizeof == 8` alone does not pin it:
// swapping `lo` and `hi` leaves the size, the alignment, and every offset and
// width in the outer struct untouched, so this file passed clean against a
// header in which every range in the ABI was inverted. For the timers and the
// content padding the Rust side then re-sorts the transposed pair silently, so
// nothing downstream complains either.
WG_STATIC_ASSERT(sizeof(struct wireguard_awg_range) == 8,
                 "wireguard_awg_range must be two uint32_t and nothing else");
WG_STATIC_ASSERT(offsetof(struct wireguard_awg_range, lo) == 0,
                 "lo must lead wireguard_awg_range");
WG_STATIC_ASSERT(offsetof(struct wireguard_awg_range, hi) == 4,
                 "hi must follow lo in wireguard_awg_range");
WG_STATIC_ASSERT(sizeof(((struct wireguard_awg_range *)0)->lo) == 4, "lo must be uint32_t");
WG_STATIC_ASSERT(sizeof(((struct wireguard_awg_range *)0)->hi) == 4, "hi must be uint32_t");

WG_STATIC_ASSERT(sizeof(struct wireguard_awg_params) == 168,
                 "wireguard_awg_params size is the ABI version anchor; it must "
                 "match the newest AWG_PARAMS_SIZE_VER* and be identical on 32- and 64-bit");

// Alignment as well as size, matching what `ffi::tests::awg_params_layout_is_pinned`
// pins with `align_of`. Neither side's offsets can see it: a `#pragma pack(1)`
// over a struct that has no padding to begin with leaves every offset and the
// total size exactly where they are, so only an explicit alignment assertion
// notices that the C declaration now permits an object the Rust declaration
// does not.
WG_STATIC_ASSERT(_Alignof(struct wireguard_awg_range) == 4,
                 "wireguard_awg_range must stay 4-byte aligned");
WG_STATIC_ASSERT(_Alignof(struct wireguard_awg_params) == 4,
                 "wireguard_awg_params must stay 4-byte aligned");

// EVERY field offset, not a sample. Sampling is not enough: narrowing one
// member to uint16_t only moves the two bytes after it into padding, leaving
// both the total size and every later offset untouched -- a change that
// silently reinterprets one field while passing any check that looks only at
// sizeof and a few landmarks. The exhaustive list is also what makes "no
// padding" a real claim rather than an arithmetic identity, since consecutive
// offsets must differ by exactly the member's width.
#define WG_OFF(field) offsetof(struct wireguard_awg_params, field)

WG_STATIC_ASSERT(WG_OFF(size) == 0,
                 "size must lead the struct: it is read before anything else is trusted");
WG_STATIC_ASSERT(WG_OFF(s1_init_junk) == 4, "s1_init_junk moved");
WG_STATIC_ASSERT(WG_OFF(s2_response_junk) == 8, "s2_response_junk moved");
WG_STATIC_ASSERT(WG_OFF(s3_cookie_junk) == 12, "s3_cookie_junk moved");
WG_STATIC_ASSERT(WG_OFF(s4_transport_junk) == 16, "s4_transport_junk moved");
WG_STATIC_ASSERT(WG_OFF(junk_packet_count) == 20, "junk_packet_count moved");
WG_STATIC_ASSERT(WG_OFF(junk_packet_size_min) == 24, "junk_packet_size_min moved");
WG_STATIC_ASSERT(WG_OFF(junk_packet_size_max) == 28, "junk_packet_size_max moved");
WG_STATIC_ASSERT(WG_OFF(junk_packet_delay_ms) == 32, "junk_packet_delay_ms moved");
WG_STATIC_ASSERT(WG_OFF(h1_init) == 36, "h1_init moved");
WG_STATIC_ASSERT(WG_OFF(h2_resp) == 44, "h2_resp moved");
WG_STATIC_ASSERT(WG_OFF(h3_cookie) == 52, "h3_cookie moved");
WG_STATIC_ASSERT(WG_OFF(h4_data) == 60, "h4_data moved");
WG_STATIC_ASSERT(WG_OFF(imitation_protocol) == 68, "imitation_protocol moved");
WG_STATIC_ASSERT(WG_OFF(imitation_browser) == 72, "imitation_browser moved");
WG_STATIC_ASSERT(WG_OFF(content_padding_addition) == 76, "content_padding_addition moved");
WG_STATIC_ASSERT(WG_OFF(content_padding_mtu) == 84, "content_padding_mtu moved");
WG_STATIC_ASSERT(WG_OFF(rekey_after_time) == 88, "rekey_after_time moved");
WG_STATIC_ASSERT(WG_OFF(rekey_timeout) == 96, "rekey_timeout moved");
WG_STATIC_ASSERT(WG_OFF(reject_after_time) == 104, "reject_after_time moved");
WG_STATIC_ASSERT(WG_OFF(keepalive_timeout) == 112, "keepalive_timeout moved");
WG_STATIC_ASSERT(WG_OFF(max_handshake_attempts) == 120, "max_handshake_attempts moved");
WG_STATIC_ASSERT(WG_OFF(header_protection_key) == 128, "header_protection_key moved");
WG_STATIC_ASSERT(WG_OFF(random_trailers) == 160, "random_trailers moved");
WG_STATIC_ASSERT(WG_OFF(disable_cookies) == 164, "disable_cookies moved");

// EVERY member's width as well. Offsets and sizeof share a blind spot:
// narrowing a member to uint16_t is absorbed by the padding that follows it,
// so the total size and every later offset stay exactly where they were while
// the member now reads two bytes instead of four. Nothing above catches that;
// this does. (Found by mutating the header and watching the check pass.)
#define WG_FIELD_SIZE(field) sizeof(((struct wireguard_awg_params *)0)->field)

WG_STATIC_ASSERT(WG_FIELD_SIZE(size) == 4, "size must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(s1_init_junk) == 4, "s1_init_junk must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(s2_response_junk) == 4, "s2_response_junk must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(s3_cookie_junk) == 4, "s3_cookie_junk must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(s4_transport_junk) == 4, "s4_transport_junk must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(junk_packet_count) == 4, "junk_packet_count must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(junk_packet_size_min) == 4, "junk_packet_size_min must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(junk_packet_size_max) == 4, "junk_packet_size_max must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(junk_packet_delay_ms) == 4, "junk_packet_delay_ms must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(h1_init) == 8, "h1_init must be a wireguard_awg_range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(h2_resp) == 8, "h2_resp must be a wireguard_awg_range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(h3_cookie) == 8, "h3_cookie must be a wireguard_awg_range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(h4_data) == 8, "h4_data must be a wireguard_awg_range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(imitation_protocol) == 4, "imitation_protocol must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(imitation_browser) == 4, "imitation_browser must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(content_padding_addition) == 8,
                 "content_padding_addition must be a wireguard_awg_range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(content_padding_mtu) == 4, "content_padding_mtu must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(rekey_after_time) == 8, "rekey_after_time must be a range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(rekey_timeout) == 8, "rekey_timeout must be a range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(reject_after_time) == 8, "reject_after_time must be a range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(keepalive_timeout) == 8, "keepalive_timeout must be a range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(max_handshake_attempts) == 8,
                 "max_handshake_attempts must be a range");
WG_STATIC_ASSERT(WG_FIELD_SIZE(header_protection_key) == 32,
                 "header_protection_key must be 32 bytes");
WG_STATIC_ASSERT(WG_FIELD_SIZE(random_trailers) == 4, "random_trailers must be uint32_t");
WG_STATIC_ASSERT(WG_FIELD_SIZE(disable_cookies) == 4, "disable_cookies must be uint32_t");

// `wireguard_result` and `stats` -- the two structs in this header whose size
// really does change with the word size (16/88 on LP64, 8/80 on ILP32, because
// both hold `size_t`), and both crossed BY VALUE as return types, which is the
// most ABI-sensitive crossing there is. The struct this file was written for
// cannot differ between the two, so it was the only one checked; these two,
// which can, had no pin anywhere in the tree. Expressed relative to
// `sizeof(size_t)` so one set of assertions holds under -m32 and -m64.
WG_STATIC_ASSERT(sizeof(struct wireguard_result) == 2 * sizeof(size_t),
                 "wireguard_result must be an enum and a size_t with no tail padding");
WG_STATIC_ASSERT(offsetof(struct wireguard_result, size) == sizeof(size_t),
                 "wireguard_result::size moved");
WG_STATIC_ASSERT(sizeof(((struct wireguard_result *)0)->size) == sizeof(size_t),
                 "wireguard_result::size must be size_t");
WG_STATIC_ASSERT(sizeof(((struct wireguard_result *)0)->op) == sizeof(int),
                 "wireguard_result::op must be a plain enum");

// The five published `stats` members, pinned where they are. `reserved` is
// deliberately NOT pinned by offset: shrinking it to make room for a new field
// is the documented, size-preserving way to extend this struct, and an
// offsetof(reserved) assertion would fail on exactly that safe path.
WG_STATIC_ASSERT(offsetof(struct stats, time_since_last_handshake) == 0, "stats layout changed");
WG_STATIC_ASSERT(offsetof(struct stats, tx_bytes) == 8, "stats::tx_bytes moved");
WG_STATIC_ASSERT(offsetof(struct stats, rx_bytes) == 8 + sizeof(size_t), "stats::rx_bytes moved");
WG_STATIC_ASSERT(offsetof(struct stats, estimated_loss) == 8 + 2 * sizeof(size_t),
                 "stats::estimated_loss moved");
WG_STATIC_ASSERT(offsetof(struct stats, estimated_rtt) == 12 + 2 * sizeof(size_t),
                 "stats::estimated_rtt moved");
WG_STATIC_ASSERT(sizeof(((struct stats *)0)->time_since_last_handshake) == 8,
                 "stats::time_since_last_handshake must be int64_t");
WG_STATIC_ASSERT(sizeof(((struct stats *)0)->tx_bytes) == sizeof(size_t),
                 "stats::tx_bytes must be size_t");
WG_STATIC_ASSERT(sizeof(((struct stats *)0)->rx_bytes) == sizeof(size_t),
                 "stats::rx_bytes must be size_t");
WG_STATIC_ASSERT(sizeof(((struct stats *)0)->estimated_loss) == 4,
                 "stats::estimated_loss must be float");
WG_STATIC_ASSERT(sizeof(((struct stats *)0)->estimated_rtt) == 4,
                 "stats::estimated_rtt must be int32_t");
// `reserved`'s WIDTH, which the total below cannot see. `stats` has tail
// padding on both word sizes, so shrinking `reserved` by up to seven bytes
// leaves `sizeof(struct stats)` exactly where it was: `uint8_t reserved[55]`
// compiles clean here under both -m32 and -m64. The Rust counterpart already
// asserts this width, so without it a header-only edit passes CI while the
// identical Rust edit fails -- the one-sided blindness this file exists to
// remove, pointing the other way. (Found by mutating the header and watching
// the check pass.)
WG_STATIC_ASSERT(sizeof(((struct stats *)0)->reserved) == 56,
                 "stats::reserved must be 56 bytes; tail padding hides a shrink from sizeof");
// The rule `reserved`'s comment states -- "decrement appropriately when adding
// new fields" -- made mechanical. The TOTAL is what must not move: 88 bytes on
// LP64, 80 on ILP32. Adding a field and shrinking `reserved` to match keeps
// this true, which is the whole point; adding one without shrinking `reserved`
// grows a struct both sides hardcode the size of, and fails here. (The safe
// path does still require editing the `reserved` width above, here and in the
// Rust test -- deliberately, so the new field cannot land on one side only.)
WG_STATIC_ASSERT(sizeof(struct stats) == 16 + 2 * sizeof(size_t) + 56,
                 "stats total size must not change; decrement reserved when adding a field");

// wireguard_packet_info: the same literals `ffi::metadata_tests` pins on the
// Rust side. Twelve uint32_t, every offset and width, size 48 and alignment 4
// at both word sizes -- no pointer, no size_t, no 64-bit member, which is why
// the sequence is two words.
#define WG_PI_OFF(field) offsetof(struct wireguard_packet_info, field)
#define WG_PI_SIZE(field) sizeof(((struct wireguard_packet_info *)0)->field)
WG_STATIC_ASSERT(sizeof(struct wireguard_packet_info) == 48, "wireguard_packet_info must be 48 bytes");
WG_STATIC_ASSERT(_Alignof(struct wireguard_packet_info) == 4,
                 "wireguard_packet_info must stay 4-byte aligned");
WG_STATIC_ASSERT(WG_PI_OFF(size) == 0 && WG_PI_SIZE(size) == 4, "size moved");
WG_STATIC_ASSERT(WG_PI_OFF(in_flags) == 4 && WG_PI_SIZE(in_flags) == 4, "in_flags moved");
WG_STATIC_ASSERT(WG_PI_OFF(max_transport_output) == 8 && WG_PI_SIZE(max_transport_output) == 4,
                 "max_transport_output moved");
WG_STATIC_ASSERT(WG_PI_OFF(max_control_output) == 12 && WG_PI_SIZE(max_control_output) == 4,
                 "max_control_output moved");
WG_STATIC_ASSERT(WG_PI_OFF(written_size) == 16 && WG_PI_SIZE(written_size) == 4,
                 "written_size moved");
WG_STATIC_ASSERT(WG_PI_OFF(input_kind) == 20 && WG_PI_SIZE(input_kind) == 4, "input_kind moved");
WG_STATIC_ASSERT(WG_PI_OFF(output_kind) == 24 && WG_PI_SIZE(output_kind) == 4,
                 "output_kind moved");
WG_STATIC_ASSERT(WG_PI_OFF(events) == 28 && WG_PI_SIZE(events) == 4, "events moved");
WG_STATIC_ASSERT(WG_PI_OFF(state) == 32 && WG_PI_SIZE(state) == 4, "state moved");
WG_STATIC_ASSERT(WG_PI_OFF(op_seq_lo) == 36 && WG_PI_SIZE(op_seq_lo) == 4, "op_seq_lo moved");
WG_STATIC_ASSERT(WG_PI_OFF(op_seq_hi) == 40 && WG_PI_SIZE(op_seq_hi) == 4, "op_seq_hi moved");
WG_STATIC_ASSERT(WG_PI_OFF(burst_due_ms) == 44 && WG_PI_SIZE(burst_due_ms) == 4,
                 "burst_due_ms moved");
WG_STATIC_ASSERT(WIREGUARD_PACKET_INFO_SIZE_V1 == 48 && WIREGUARD_PACKET_INFO_SIZE_MAX == 1024 &&
                     WIREGUARD_PACKET_INFO_OUTPUT_START == 16,
                 "packet_info extent constants changed");

// The four metadata entry points, signatures written out.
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

// The declaration the client links against. Taking its address is enough to
// require that it exists with exactly this signature.
static struct wireguard_tunnel *(*const check_ctor)(
    const char *, const char *, const char *, uint16_t, uint32_t,
    const struct wireguard_awg_params *, const char *) = new_tunnel_with_awg_params;

// The MTU setter, pinned here as well as in ffi-header-cpp-check.cpp. The C++
// probe alone is not enough: this is the only file that compiles the header as
// C11, so it is the only place the setter's `bool` is C's `_Bool` from
// <stdbool.h> rather than a C++ built-in type. A constructor whose signature is
// checked is no use if the refresh a caller must reach after construction is
// checked in only one of the two languages the header claims to serve.
static bool (*const check_mtu)(const struct wireguard_tunnel *,
                               uint32_t) = wireguard_set_content_padding_mtu;

// Referenced so no compiler warns it is unused; never called. Returns the
// address OF the pointer, not the pointer cast to void*: converting a function
// pointer to an object pointer is not conforming C (ISO C 6.3.2.3 covers only
// object pointers), and -Wpedantic diagnoses it -- an odd thing to leave in the
// one file whose job is to police conformance.
const void *wg_ffi_layout_check_anchor(void)
{
    // Both pointers referenced, so neither can be optimised out or warned
    // unused. The condition is never false; it exists only to name check_mtu.
    return check_mtu ? (const void *)&check_ctor : (const void *)&check_mtu;
}

// The metadata entry points, referenced the same way.
const void *wg_ffi_layout_check_ex_anchor(int which);
const void *wg_ffi_layout_check_ex_anchor(int which)
{
    switch (which) {
    case 0:
        return (const void *)&check_read_ex;
    case 1:
        return (const void *)&check_write_ex;
    case 2:
        return (const void *)&check_tick_ex;
    default:
        return (const void *)&check_force_ex;
    }
}

// The DPLPMTUD ABI (R3 section 9), every record field's offset and width, and
// every entry point's signature: the literals R3's table gives, which
// `ffi::pmtu_tests::pmtu_ffi_layout_is_pinned` asserts independently on the
// Rust side, at both word sizes -- no pointer, size_t, bool, enum or native
// uint64_t inside a record, so 32- and 64-bit layouts are identical.
#define ALIGNOF(t) _Alignof(t)
#define FIELD_SIZE(t, f) sizeof(((t *)0)->f)
WG_STATIC_ASSERT(WIREGUARD_ERROR_PMTU_API_REQUIRED == 20 && WIREGUARD_ERROR_INVALID_PACKET_INFO == 19,
                 "legacy errors keep 0..19; 20 is appended");
WG_STATIC_ASSERT(WGP_ABI_VERSION == 1 && WGP_MAX_RECORD_SIZE == 1024, "record contract constants");
WG_STATIC_ASSERT(WGP_E_INVALID == -1 && WGP_E_SEND_OUTCOME_UNKNOWN == -14, "result namespace");
WG_STATIC_ASSERT(sizeof(struct wgp_u64) == 8 && ALIGNOF(struct wgp_u64) == 4, "wgp_u64 is two uint32_t");
WG_STATIC_ASSERT(offsetof(struct wgp_u64, lo) == 0 && offsetof(struct wgp_u64, hi) == 4, "wgp_u64 is lo then hi");
WG_STATIC_ASSERT(sizeof(struct wgp_hdr) == 16 && ALIGNOF(struct wgp_hdr) == 4, "wgp_hdr is 16 bytes");
WG_STATIC_ASSERT(offsetof(struct wgp_hdr, struct_size) == 0 && FIELD_SIZE(struct wgp_hdr, struct_size) == 4, "wgp_hdr.struct_size moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hdr, abi_version) == 4 && FIELD_SIZE(struct wgp_hdr, abi_version) == 4, "wgp_hdr.abi_version moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hdr, flags) == 8 && FIELD_SIZE(struct wgp_hdr, flags) == 4, "wgp_hdr.flags moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hdr, reserved) == 12 && FIELD_SIZE(struct wgp_hdr, reserved) == 4, "wgp_hdr.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_config_v1) == 64 && ALIGNOF(struct wgp_config_v1) == 4, "wgp_config_v1 is 64 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, hdr) == 0 && FIELD_SIZE(struct wgp_config_v1, hdr) == 16, "wgp_config_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, policy) == 16 && FIELD_SIZE(struct wgp_config_v1, policy) == 4, "wgp_config_v1.policy moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, family) == 20 && FIELD_SIZE(struct wgp_config_v1, family) == 4, "wgp_config_v1.family moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, base_u) == 24 && FIELD_SIZE(struct wgp_config_v1, base_u) == 4, "wgp_config_v1.base_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, floor_u) == 28 && FIELD_SIZE(struct wgp_config_v1, floor_u) == 4, "wgp_config_v1.floor_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, maximum_u) == 32 && FIELD_SIZE(struct wgp_config_v1, maximum_u) == 4, "wgp_config_v1.maximum_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, fallback_u) == 36 && FIELD_SIZE(struct wgp_config_v1, fallback_u) == 4, "wgp_config_v1.fallback_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, bootstrap_u) == 40 && FIELD_SIZE(struct wgp_config_v1, bootstrap_u) == 4, "wgp_config_v1.bootstrap_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, receive_max_u) == 44 && FIELD_SIZE(struct wgp_config_v1, receive_max_u) == 4, "wgp_config_v1.receive_max_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, host_features) == 48 && FIELD_SIZE(struct wgp_config_v1, host_features) == 4, "wgp_config_v1.host_features moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, profile_id) == 52 && FIELD_SIZE(struct wgp_config_v1, profile_id) == 4, "wgp_config_v1.profile_id moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v1, reserved) == 56 && FIELD_SIZE(struct wgp_config_v1, reserved) == 8, "wgp_config_v1.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_path_v1) == 56 && ALIGNOF(struct wgp_path_v1) == 4, "wgp_path_v1 is 56 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, hdr) == 0 && FIELD_SIZE(struct wgp_path_v1, hdr) == 16, "wgp_path_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, path_generation) == 16 && FIELD_SIZE(struct wgp_path_v1, path_generation) == 8, "wgp_path_v1.path_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, profile_generation) == 24 && FIELD_SIZE(struct wgp_path_v1, profile_generation) == 8, "wgp_path_v1.profile_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, hard_u) == 32 && FIELD_SIZE(struct wgp_path_v1, hard_u) == 4, "wgp_path_v1.hard_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, ip_header_bytes) == 36 && FIELD_SIZE(struct wgp_path_v1, ip_header_bytes) == 4, "wgp_path_v1.ip_header_bytes moved");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, qualification_bits) == 40 && FIELD_SIZE(struct wgp_path_v1, qualification_bits) == 4, "wgp_path_v1.qualification_bits moved");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, family) == 44 && FIELD_SIZE(struct wgp_path_v1, family) == 4, "wgp_path_v1.family moved");
WG_STATIC_ASSERT(offsetof(struct wgp_path_v1, reserved) == 48 && FIELD_SIZE(struct wgp_path_v1, reserved) == 8, "wgp_path_v1.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_rx_v1) == 104 && ALIGNOF(struct wgp_rx_v1) == 4, "wgp_rx_v1 is 104 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_rx_v1, hdr) == 0 && FIELD_SIZE(struct wgp_rx_v1, hdr) == 16, "wgp_rx_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_rx_v1, candidate_path) == 16 && FIELD_SIZE(struct wgp_rx_v1, candidate_path) == 56, "wgp_rx_v1.candidate_path moved");
WG_STATIC_ASSERT(offsetof(struct wgp_rx_v1, source_family) == 72 && FIELD_SIZE(struct wgp_rx_v1, source_family) == 4, "wgp_rx_v1.source_family moved");
WG_STATIC_ASSERT(offsetof(struct wgp_rx_v1, source_port) == 76 && FIELD_SIZE(struct wgp_rx_v1, source_port) == 4, "wgp_rx_v1.source_port moved");
WG_STATIC_ASSERT(offsetof(struct wgp_rx_v1, source_address) == 80 && FIELD_SIZE(struct wgp_rx_v1, source_address) == 16, "wgp_rx_v1.source_address moved");
WG_STATIC_ASSERT(offsetof(struct wgp_rx_v1, original_u) == 96 && FIELD_SIZE(struct wgp_rx_v1, original_u) == 4, "wgp_rx_v1.original_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_rx_v1, receive_flags) == 100 && FIELD_SIZE(struct wgp_rx_v1, receive_flags) == 4, "wgp_rx_v1.receive_flags moved");
WG_STATIC_ASSERT(sizeof(struct wgp_limits_v1) == 32 && ALIGNOF(struct wgp_limits_v1) == 4, "wgp_limits_v1 is 32 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_limits_v1, hdr) == 0 && FIELD_SIZE(struct wgp_limits_v1, hdr) == 16, "wgp_limits_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_limits_v1, transport_u) == 16 && FIELD_SIZE(struct wgp_limits_v1, transport_u) == 4, "wgp_limits_v1.transport_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_limits_v1, control_u) == 20 && FIELD_SIZE(struct wgp_limits_v1, control_u) == 4, "wgp_limits_v1.control_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_limits_v1, candidate_u) == 24 && FIELD_SIZE(struct wgp_limits_v1, candidate_u) == 4, "wgp_limits_v1.candidate_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_limits_v1, reserved) == 28 && FIELD_SIZE(struct wgp_limits_v1, reserved) == 4, "wgp_limits_v1.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_inner_v1) == 64 && ALIGNOF(struct wgp_inner_v1) == 4, "wgp_inner_v1 is 64 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_inner_v1, hdr) == 0 && FIELD_SIZE(struct wgp_inner_v1, hdr) == 16, "wgp_inner_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_inner_v1, local_ipv4) == 16 && FIELD_SIZE(struct wgp_inner_v1, local_ipv4) == 4, "wgp_inner_v1.local_ipv4 moved");
WG_STATIC_ASSERT(offsetof(struct wgp_inner_v1, local_ipv6) == 20 && FIELD_SIZE(struct wgp_inner_v1, local_ipv6) == 16, "wgp_inner_v1.local_ipv6 moved");
WG_STATIC_ASSERT(offsetof(struct wgp_inner_v1, address_flags) == 36 && FIELD_SIZE(struct wgp_inner_v1, address_flags) == 4, "wgp_inner_v1.address_flags moved");
WG_STATIC_ASSERT(offsetof(struct wgp_inner_v1, reserved) == 40 && FIELD_SIZE(struct wgp_inner_v1, reserved) == 24, "wgp_inner_v1.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_event_v1) == 64 && ALIGNOF(struct wgp_event_v1) == 4, "wgp_event_v1 is 64 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, hdr) == 0 && FIELD_SIZE(struct wgp_event_v1, hdr) == 16, "wgp_event_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, kind) == 16 && FIELD_SIZE(struct wgp_event_v1, kind) == 4, "wgp_event_v1.kind moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, code) == 20 && FIELD_SIZE(struct wgp_event_v1, code) == 4, "wgp_event_v1.code moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, handle) == 24 && FIELD_SIZE(struct wgp_event_v1, handle) == 8, "wgp_event_v1.handle moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, accepted_at_ms) == 32 && FIELD_SIZE(struct wgp_event_v1, accepted_at_ms) == 8, "wgp_event_v1.accepted_at_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, path_generation) == 40 && FIELD_SIZE(struct wgp_event_v1, path_generation) == 8, "wgp_event_v1.path_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, profile_generation) == 48 && FIELD_SIZE(struct wgp_event_v1, profile_generation) == 8, "wgp_event_v1.profile_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, actual_u) == 56 && FIELD_SIZE(struct wgp_event_v1, actual_u) == 4, "wgp_event_v1.actual_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_event_v1, numeric_limit_u) == 60 && FIELD_SIZE(struct wgp_event_v1, numeric_limit_u) == 4, "wgp_event_v1.numeric_limit_u moved");
WG_STATIC_ASSERT(sizeof(struct wgp_result_v1) == 96 && ALIGNOF(struct wgp_result_v1) == 4, "wgp_result_v1 is 96 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, hdr) == 0 && FIELD_SIZE(struct wgp_result_v1, hdr) == 16, "wgp_result_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, kind) == 16 && FIELD_SIZE(struct wgp_result_v1, kind) == 4, "wgp_result_v1.kind moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, code) == 20 && FIELD_SIZE(struct wgp_result_v1, code) == 4, "wgp_result_v1.code moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, handle) == 24 && FIELD_SIZE(struct wgp_result_v1, handle) == 8, "wgp_result_v1.handle moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, path_generation) == 32 && FIELD_SIZE(struct wgp_result_v1, path_generation) == 8, "wgp_result_v1.path_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, session_generation) == 40 && FIELD_SIZE(struct wgp_result_v1, session_generation) == 8, "wgp_result_v1.session_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, profile_generation) == 48 && FIELD_SIZE(struct wgp_result_v1, profile_generation) == 8, "wgp_result_v1.profile_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, evidence_generation) == 56 && FIELD_SIZE(struct wgp_result_v1, evidence_generation) == 8, "wgp_result_v1.evidence_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, output_len) == 64 && FIELD_SIZE(struct wgp_result_v1, output_len) == 4, "wgp_result_v1.output_len moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, required_len) == 68 && FIELD_SIZE(struct wgp_result_v1, required_len) == 4, "wgp_result_v1.required_len moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, allowed_len) == 72 && FIELD_SIZE(struct wgp_result_v1, allowed_len) == 4, "wgp_result_v1.allowed_len moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, input_consumed) == 76 && FIELD_SIZE(struct wgp_result_v1, input_consumed) == 4, "wgp_result_v1.input_consumed moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, next_deadline_ms) == 80 && FIELD_SIZE(struct wgp_result_v1, next_deadline_ms) == 8, "wgp_result_v1.next_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, event_flags) == 88 && FIELD_SIZE(struct wgp_result_v1, event_flags) == 4, "wgp_result_v1.event_flags moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v1, reason) == 92 && FIELD_SIZE(struct wgp_result_v1, reason) == 4, "wgp_result_v1.reason moved");
WG_STATIC_ASSERT(sizeof(struct wgp_status_v1) == 192 && ALIGNOF(struct wgp_status_v1) == 4, "wgp_status_v1 is 192 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, hdr) == 0 && FIELD_SIZE(struct wgp_status_v1, hdr) == 16, "wgp_status_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, state) == 16 && FIELD_SIZE(struct wgp_status_v1, state) == 4, "wgp_status_v1.state moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, tier) == 20 && FIELD_SIZE(struct wgp_status_v1, tier) == 4, "wgp_status_v1.tier moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, capability_outcome) == 24 && FIELD_SIZE(struct wgp_status_v1, capability_outcome) == 4, "wgp_status_v1.capability_outcome moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, reason) == 28 && FIELD_SIZE(struct wgp_status_v1, reason) == 4, "wgp_status_v1.reason moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, path_generation) == 32 && FIELD_SIZE(struct wgp_status_v1, path_generation) == 8, "wgp_status_v1.path_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, session_generation) == 40 && FIELD_SIZE(struct wgp_status_v1, session_generation) == 8, "wgp_status_v1.session_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, profile_generation) == 48 && FIELD_SIZE(struct wgp_status_v1, profile_generation) == 8, "wgp_status_v1.profile_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, evidence_generation) == 56 && FIELD_SIZE(struct wgp_status_v1, evidence_generation) == 8, "wgp_status_v1.evidence_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, operational_u) == 64 && FIELD_SIZE(struct wgp_status_v1, operational_u) == 4, "wgp_status_v1.operational_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, configured_u) == 68 && FIELD_SIZE(struct wgp_status_v1, configured_u) == 4, "wgp_status_v1.configured_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, hinted_u) == 72 && FIELD_SIZE(struct wgp_status_v1, hinted_u) == 4, "wgp_status_v1.hinted_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, confirmed_u) == 76 && FIELD_SIZE(struct wgp_status_v1, confirmed_u) == 4, "wgp_status_v1.confirmed_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, inner_mps) == 80 && FIELD_SIZE(struct wgp_status_v1, inner_mps) == 4, "wgp_status_v1.inner_mps moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, upper_u) == 84 && FIELD_SIZE(struct wgp_status_v1, upper_u) == 4, "wgp_status_v1.upper_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, confirmation_age_ms) == 88 && FIELD_SIZE(struct wgp_status_v1, confirmation_age_ms) == 8, "wgp_status_v1.confirmation_age_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, next_deadline_ms) == 96 && FIELD_SIZE(struct wgp_status_v1, next_deadline_ms) == 8, "wgp_status_v1.next_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, value_flags) == 104 && FIELD_SIZE(struct wgp_status_v1, value_flags) == 4, "wgp_status_v1.value_flags moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, attempts) == 108 && FIELD_SIZE(struct wgp_status_v1, attempts) == 4, "wgp_status_v1.attempts moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, queued_inner_bytes) == 112 && FIELD_SIZE(struct wgp_status_v1, queued_inner_bytes) == 4, "wgp_status_v1.queued_inner_bytes moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, pending_count) == 116 && FIELD_SIZE(struct wgp_status_v1, pending_count) == 4, "wgp_status_v1.pending_count moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, confirmation_due_ms) == 120 && FIELD_SIZE(struct wgp_status_v1, confirmation_due_ms) == 8, "wgp_status_v1.confirmation_due_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, evidence_expiry_ms) == 128 && FIELD_SIZE(struct wgp_status_v1, evidence_expiry_ms) == 8, "wgp_status_v1.evidence_expiry_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, activation_deadline_ms) == 136 && FIELD_SIZE(struct wgp_status_v1, activation_deadline_ms) == 8, "wgp_status_v1.activation_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, readiness_deadline_ms) == 144 && FIELD_SIZE(struct wgp_status_v1, readiness_deadline_ms) == 8, "wgp_status_v1.readiness_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, evidence_scope) == 152 && FIELD_SIZE(struct wgp_status_v1, evidence_scope) == 4, "wgp_status_v1.evidence_scope moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, upper_provenance) == 156 && FIELD_SIZE(struct wgp_status_v1, upper_provenance) == 4, "wgp_status_v1.upper_provenance moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, operational_provenance) == 160 && FIELD_SIZE(struct wgp_status_v1, operational_provenance) == 4, "wgp_status_v1.operational_provenance moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, observed_u) == 164 && FIELD_SIZE(struct wgp_status_v1, observed_u) == 4, "wgp_status_v1.observed_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, outstanding_outputs) == 168 && FIELD_SIZE(struct wgp_status_v1, outstanding_outputs) == 4, "wgp_status_v1.outstanding_outputs moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, inbound_base_seen) == 172 && FIELD_SIZE(struct wgp_status_v1, inbound_base_seen) == 4, "wgp_status_v1.inbound_base_seen moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v1, reserved) == 176 && FIELD_SIZE(struct wgp_status_v1, reserved) == 16, "wgp_status_v1.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_update_v1) == 48 && ALIGNOF(struct wgp_update_v1) == 4, "wgp_update_v1 is 48 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_update_v1, hdr) == 0 && FIELD_SIZE(struct wgp_update_v1, hdr) == 16, "wgp_update_v1.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_update_v1, update_mask) == 16 && FIELD_SIZE(struct wgp_update_v1, update_mask) == 4, "wgp_update_v1.update_mask moved");
WG_STATIC_ASSERT(offsetof(struct wgp_update_v1, content_padding_mtu) == 20 && FIELD_SIZE(struct wgp_update_v1, content_padding_mtu) == 4, "wgp_update_v1.content_padding_mtu moved");
WG_STATIC_ASSERT(offsetof(struct wgp_update_v1, keepalive_low) == 24 && FIELD_SIZE(struct wgp_update_v1, keepalive_low) == 4, "wgp_update_v1.keepalive_low moved");
WG_STATIC_ASSERT(offsetof(struct wgp_update_v1, keepalive_high) == 28 && FIELD_SIZE(struct wgp_update_v1, keepalive_high) == 4, "wgp_update_v1.keepalive_high moved");
WG_STATIC_ASSERT(offsetof(struct wgp_update_v1, new_profile_generation) == 32 && FIELD_SIZE(struct wgp_update_v1, new_profile_generation) == 8, "wgp_update_v1.new_profile_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_update_v1, reserved) == 40 && FIELD_SIZE(struct wgp_update_v1, reserved) == 8, "wgp_update_v1.reserved moved");

// Version 2: the literals of the secondary contract's section 13.2 tables, which
// `pmtu_ffi_v2_layout_is_pinned` asserts independently on the Rust side.
WG_STATIC_ASSERT(WGP_ABI_VERSION == 1 && WGP_ABI_VERSION_2 == 2, "two record ABIs");
WG_STATIC_ASSERT(WGP_HOST_TARGET_ROUTED == 8 && WGP_HINT_HOST_REPORTS == 1 && WGP_QUOTE_UDP_PAYLOAD == 1, "v2 feature bits");
WG_STATIC_ASSERT(WGP_SEC_UPDATE_TARGET == 1 && WGP_SEC_UPDATE_CREDENTIAL == 2 && WGP_SEC_DISABLE == 4, "v2 update masks");
WG_STATIC_ASSERT(WGP_EV_SECONDARY_OUTPUT == 512 && WGP_EV_SECONDARY_CONSUMED == 1024, "v2 event flags");
WG_STATIC_ASSERT(sizeof(struct wgp_config_v2) == 120 && ALIGNOF(struct wgp_config_v2) == 4, "wgp_config_v2 is 120 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, hdr) == 0 && FIELD_SIZE(struct wgp_config_v2, hdr) == 16, "wgp_config_v2.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, policy) == 16 && FIELD_SIZE(struct wgp_config_v2, policy) == 4, "wgp_config_v2.policy moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, family) == 20 && FIELD_SIZE(struct wgp_config_v2, family) == 4, "wgp_config_v2.family moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, base_u) == 24 && FIELD_SIZE(struct wgp_config_v2, base_u) == 4, "wgp_config_v2.base_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, floor_u) == 28 && FIELD_SIZE(struct wgp_config_v2, floor_u) == 4, "wgp_config_v2.floor_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, maximum_u) == 32 && FIELD_SIZE(struct wgp_config_v2, maximum_u) == 4, "wgp_config_v2.maximum_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, fallback_u) == 36 && FIELD_SIZE(struct wgp_config_v2, fallback_u) == 4, "wgp_config_v2.fallback_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, bootstrap_u) == 40 && FIELD_SIZE(struct wgp_config_v2, bootstrap_u) == 4, "wgp_config_v2.bootstrap_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, receive_max_u) == 44 && FIELD_SIZE(struct wgp_config_v2, receive_max_u) == 4, "wgp_config_v2.receive_max_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, host_features) == 48 && FIELD_SIZE(struct wgp_config_v2, host_features) == 4, "wgp_config_v2.host_features moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, profile_id) == 52 && FIELD_SIZE(struct wgp_config_v2, profile_id) == 4, "wgp_config_v2.profile_id moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, secondary_tier) == 56 && FIELD_SIZE(struct wgp_config_v2, secondary_tier) == 4, "wgp_config_v2.secondary_tier moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, secondary_scope) == 60 && FIELD_SIZE(struct wgp_config_v2, secondary_scope) == 4, "wgp_config_v2.secondary_scope moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, inner_family) == 64 && FIELD_SIZE(struct wgp_config_v2, inner_family) == 4, "wgp_config_v2.inner_family moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, target_port) == 68 && FIELD_SIZE(struct wgp_config_v2, target_port) == 4, "wgp_config_v2.target_port moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, target_address) == 72 && FIELD_SIZE(struct wgp_config_v2, target_address) == 16, "wgp_config_v2.target_address moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, source_address) == 88 && FIELD_SIZE(struct wgp_config_v2, source_address) == 16, "wgp_config_v2.source_address moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, hint_features) == 104 && FIELD_SIZE(struct wgp_config_v2, hint_features) == 4, "wgp_config_v2.hint_features moved");
WG_STATIC_ASSERT(offsetof(struct wgp_config_v2, reserved) == 108 && FIELD_SIZE(struct wgp_config_v2, reserved) == 12, "wgp_config_v2.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_credential_v2) == 64 && ALIGNOF(struct wgp_credential_v2) == 4, "wgp_credential_v2 is 64 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_credential_v2, hdr) == 0 && FIELD_SIZE(struct wgp_credential_v2, hdr) == 16, "wgp_credential_v2.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_credential_v2, key_id) == 16 && FIELD_SIZE(struct wgp_credential_v2, key_id) == 4, "wgp_credential_v2.key_id moved");
WG_STATIC_ASSERT(offsetof(struct wgp_credential_v2, reserved0) == 20 && FIELD_SIZE(struct wgp_credential_v2, reserved0) == 4, "wgp_credential_v2.reserved0 moved");
WG_STATIC_ASSERT(offsetof(struct wgp_credential_v2, secret) == 24 && FIELD_SIZE(struct wgp_credential_v2, secret) == 32, "wgp_credential_v2.secret moved");
WG_STATIC_ASSERT(offsetof(struct wgp_credential_v2, reserved) == 56 && FIELD_SIZE(struct wgp_credential_v2, reserved) == 8, "wgp_credential_v2.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_secondary_v2) == 80 && ALIGNOF(struct wgp_secondary_v2) == 4, "wgp_secondary_v2 is 80 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, hdr) == 0 && FIELD_SIZE(struct wgp_secondary_v2, hdr) == 16, "wgp_secondary_v2.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, update_mask) == 16 && FIELD_SIZE(struct wgp_secondary_v2, update_mask) == 4, "wgp_secondary_v2.update_mask moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, secondary_tier) == 20 && FIELD_SIZE(struct wgp_secondary_v2, secondary_tier) == 4, "wgp_secondary_v2.secondary_tier moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, secondary_scope) == 24 && FIELD_SIZE(struct wgp_secondary_v2, secondary_scope) == 4, "wgp_secondary_v2.secondary_scope moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, inner_family) == 28 && FIELD_SIZE(struct wgp_secondary_v2, inner_family) == 4, "wgp_secondary_v2.inner_family moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, target_port) == 32 && FIELD_SIZE(struct wgp_secondary_v2, target_port) == 4, "wgp_secondary_v2.target_port moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, target_address) == 36 && FIELD_SIZE(struct wgp_secondary_v2, target_address) == 16, "wgp_secondary_v2.target_address moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, source_address) == 52 && FIELD_SIZE(struct wgp_secondary_v2, source_address) == 16, "wgp_secondary_v2.source_address moved");
WG_STATIC_ASSERT(offsetof(struct wgp_secondary_v2, reserved) == 68 && FIELD_SIZE(struct wgp_secondary_v2, reserved) == 12, "wgp_secondary_v2.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_hint_v2) == 96 && ALIGNOF(struct wgp_hint_v2) == 4, "wgp_hint_v2 is 96 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, hdr) == 0 && FIELD_SIZE(struct wgp_hint_v2, hdr) == 16, "wgp_hint_v2.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, origin) == 16 && FIELD_SIZE(struct wgp_hint_v2, origin) == 4, "wgp_hint_v2.origin moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, icmp_type) == 20 && FIELD_SIZE(struct wgp_hint_v2, icmp_type) == 4, "wgp_hint_v2.icmp_type moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, icmp_code) == 24 && FIELD_SIZE(struct wgp_hint_v2, icmp_code) == 4, "wgp_hint_v2.icmp_code moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, kind) == 28 && FIELD_SIZE(struct wgp_hint_v2, kind) == 4, "wgp_hint_v2.kind moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, mtu) == 32 && FIELD_SIZE(struct wgp_hint_v2, mtu) == 4, "wgp_hint_v2.mtu moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, path_generation) == 36 && FIELD_SIZE(struct wgp_hint_v2, path_generation) == 8, "wgp_hint_v2.path_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, received_at_ms) == 44 && FIELD_SIZE(struct wgp_hint_v2, received_at_ms) == 8, "wgp_hint_v2.received_at_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, dst_family) == 52 && FIELD_SIZE(struct wgp_hint_v2, dst_family) == 4, "wgp_hint_v2.dst_family moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, dst_port) == 56 && FIELD_SIZE(struct wgp_hint_v2, dst_port) == 4, "wgp_hint_v2.dst_port moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, dst_address) == 60 && FIELD_SIZE(struct wgp_hint_v2, dst_address) == 16, "wgp_hint_v2.dst_address moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, quote_flags) == 76 && FIELD_SIZE(struct wgp_hint_v2, quote_flags) == 4, "wgp_hint_v2.quote_flags moved");
WG_STATIC_ASSERT(offsetof(struct wgp_hint_v2, reserved) == 80 && FIELD_SIZE(struct wgp_hint_v2, reserved) == 16, "wgp_hint_v2.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_result_v2) == 112 && ALIGNOF(struct wgp_result_v2) == 4, "wgp_result_v2 is 112 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, hdr) == 0 && FIELD_SIZE(struct wgp_result_v2, hdr) == 16, "wgp_result_v2.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, kind) == 16 && FIELD_SIZE(struct wgp_result_v2, kind) == 4, "wgp_result_v2.kind moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, code) == 20 && FIELD_SIZE(struct wgp_result_v2, code) == 4, "wgp_result_v2.code moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, handle) == 24 && FIELD_SIZE(struct wgp_result_v2, handle) == 8, "wgp_result_v2.handle moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, path_generation) == 32 && FIELD_SIZE(struct wgp_result_v2, path_generation) == 8, "wgp_result_v2.path_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, session_generation) == 40 && FIELD_SIZE(struct wgp_result_v2, session_generation) == 8, "wgp_result_v2.session_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, profile_generation) == 48 && FIELD_SIZE(struct wgp_result_v2, profile_generation) == 8, "wgp_result_v2.profile_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, evidence_generation) == 56 && FIELD_SIZE(struct wgp_result_v2, evidence_generation) == 8, "wgp_result_v2.evidence_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, output_len) == 64 && FIELD_SIZE(struct wgp_result_v2, output_len) == 4, "wgp_result_v2.output_len moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, required_len) == 68 && FIELD_SIZE(struct wgp_result_v2, required_len) == 4, "wgp_result_v2.required_len moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, allowed_len) == 72 && FIELD_SIZE(struct wgp_result_v2, allowed_len) == 4, "wgp_result_v2.allowed_len moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, input_consumed) == 76 && FIELD_SIZE(struct wgp_result_v2, input_consumed) == 4, "wgp_result_v2.input_consumed moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, next_deadline_ms) == 80 && FIELD_SIZE(struct wgp_result_v2, next_deadline_ms) == 8, "wgp_result_v2.next_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, event_flags) == 88 && FIELD_SIZE(struct wgp_result_v2, event_flags) == 4, "wgp_result_v2.event_flags moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, reason) == 92 && FIELD_SIZE(struct wgp_result_v2, reason) == 4, "wgp_result_v2.reason moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, secondary_disposition) == 96 && FIELD_SIZE(struct wgp_result_v2, secondary_disposition) == 4, "wgp_result_v2.secondary_disposition moved");
WG_STATIC_ASSERT(offsetof(struct wgp_result_v2, reserved) == 100 && FIELD_SIZE(struct wgp_result_v2, reserved) == 12, "wgp_result_v2.reserved moved");
WG_STATIC_ASSERT(sizeof(struct wgp_status_v2) == 272 && ALIGNOF(struct wgp_status_v2) == 4, "wgp_status_v2 is 272 bytes, 4-aligned");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, hdr) == 0 && FIELD_SIZE(struct wgp_status_v2, hdr) == 16, "wgp_status_v2.hdr moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, state) == 16 && FIELD_SIZE(struct wgp_status_v2, state) == 4, "wgp_status_v2.state moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, tier) == 20 && FIELD_SIZE(struct wgp_status_v2, tier) == 4, "wgp_status_v2.tier moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, capability_outcome) == 24 && FIELD_SIZE(struct wgp_status_v2, capability_outcome) == 4, "wgp_status_v2.capability_outcome moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, reason) == 28 && FIELD_SIZE(struct wgp_status_v2, reason) == 4, "wgp_status_v2.reason moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, path_generation) == 32 && FIELD_SIZE(struct wgp_status_v2, path_generation) == 8, "wgp_status_v2.path_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, session_generation) == 40 && FIELD_SIZE(struct wgp_status_v2, session_generation) == 8, "wgp_status_v2.session_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, profile_generation) == 48 && FIELD_SIZE(struct wgp_status_v2, profile_generation) == 8, "wgp_status_v2.profile_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, evidence_generation) == 56 && FIELD_SIZE(struct wgp_status_v2, evidence_generation) == 8, "wgp_status_v2.evidence_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, operational_u) == 64 && FIELD_SIZE(struct wgp_status_v2, operational_u) == 4, "wgp_status_v2.operational_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, configured_u) == 68 && FIELD_SIZE(struct wgp_status_v2, configured_u) == 4, "wgp_status_v2.configured_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, hinted_u) == 72 && FIELD_SIZE(struct wgp_status_v2, hinted_u) == 4, "wgp_status_v2.hinted_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, confirmed_u) == 76 && FIELD_SIZE(struct wgp_status_v2, confirmed_u) == 4, "wgp_status_v2.confirmed_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, inner_mps) == 80 && FIELD_SIZE(struct wgp_status_v2, inner_mps) == 4, "wgp_status_v2.inner_mps moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, upper_u) == 84 && FIELD_SIZE(struct wgp_status_v2, upper_u) == 4, "wgp_status_v2.upper_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, confirmation_age_ms) == 88 && FIELD_SIZE(struct wgp_status_v2, confirmation_age_ms) == 8, "wgp_status_v2.confirmation_age_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, next_deadline_ms) == 96 && FIELD_SIZE(struct wgp_status_v2, next_deadline_ms) == 8, "wgp_status_v2.next_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, value_flags) == 104 && FIELD_SIZE(struct wgp_status_v2, value_flags) == 4, "wgp_status_v2.value_flags moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, attempts) == 108 && FIELD_SIZE(struct wgp_status_v2, attempts) == 4, "wgp_status_v2.attempts moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, queued_inner_bytes) == 112 && FIELD_SIZE(struct wgp_status_v2, queued_inner_bytes) == 4, "wgp_status_v2.queued_inner_bytes moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, pending_count) == 116 && FIELD_SIZE(struct wgp_status_v2, pending_count) == 4, "wgp_status_v2.pending_count moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, confirmation_due_ms) == 120 && FIELD_SIZE(struct wgp_status_v2, confirmation_due_ms) == 8, "wgp_status_v2.confirmation_due_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, evidence_expiry_ms) == 128 && FIELD_SIZE(struct wgp_status_v2, evidence_expiry_ms) == 8, "wgp_status_v2.evidence_expiry_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, activation_deadline_ms) == 136 && FIELD_SIZE(struct wgp_status_v2, activation_deadline_ms) == 8, "wgp_status_v2.activation_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, readiness_deadline_ms) == 144 && FIELD_SIZE(struct wgp_status_v2, readiness_deadline_ms) == 8, "wgp_status_v2.readiness_deadline_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, evidence_scope) == 152 && FIELD_SIZE(struct wgp_status_v2, evidence_scope) == 4, "wgp_status_v2.evidence_scope moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, upper_provenance) == 156 && FIELD_SIZE(struct wgp_status_v2, upper_provenance) == 4, "wgp_status_v2.upper_provenance moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, operational_provenance) == 160 && FIELD_SIZE(struct wgp_status_v2, operational_provenance) == 4, "wgp_status_v2.operational_provenance moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, observed_u) == 164 && FIELD_SIZE(struct wgp_status_v2, observed_u) == 4, "wgp_status_v2.observed_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, outstanding_outputs) == 168 && FIELD_SIZE(struct wgp_status_v2, outstanding_outputs) == 4, "wgp_status_v2.outstanding_outputs moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, inbound_base_seen) == 172 && FIELD_SIZE(struct wgp_status_v2, inbound_base_seen) == 4, "wgp_status_v2.inbound_base_seen moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, reserved0) == 176 && FIELD_SIZE(struct wgp_status_v2, reserved0) == 16, "wgp_status_v2.reserved0 moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, secondary_outcome) == 192 && FIELD_SIZE(struct wgp_status_v2, secondary_outcome) == 4, "wgp_status_v2.secondary_outcome moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, rr_upper_u) == 196 && FIELD_SIZE(struct wgp_status_v2, rr_upper_u) == 4, "wgp_status_v2.rr_upper_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, local_bound_u) == 200 && FIELD_SIZE(struct wgp_status_v2, local_bound_u) == 4, "wgp_status_v2.local_bound_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, os_hint_u) == 204 && FIELD_SIZE(struct wgp_status_v2, os_hint_u) == 4, "wgp_status_v2.os_hint_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, os_hint_grade) == 208 && FIELD_SIZE(struct wgp_status_v2, os_hint_grade) == 4, "wgp_status_v2.os_hint_grade moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, value_flags2) == 212 && FIELD_SIZE(struct wgp_status_v2, value_flags2) == 4, "wgp_status_v2.value_flags2 moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, os_hint_age_ms) == 216 && FIELD_SIZE(struct wgp_status_v2, os_hint_age_ms) == 8, "wgp_status_v2.os_hint_age_ms moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, secondary_generation) == 224 && FIELD_SIZE(struct wgp_status_v2, secondary_generation) == 8, "wgp_status_v2.secondary_generation moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, reverse_envelope_u) == 232 && FIELD_SIZE(struct wgp_status_v2, reverse_envelope_u) == 4, "wgp_status_v2.reverse_envelope_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, hints_applied) == 236 && FIELD_SIZE(struct wgp_status_v2, hints_applied) == 4, "wgp_status_v2.hints_applied moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, hints_ignored) == 240 && FIELD_SIZE(struct wgp_status_v2, hints_ignored) == 4, "wgp_status_v2.hints_ignored moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, claimed_unmatched) == 244 && FIELD_SIZE(struct wgp_status_v2, claimed_unmatched) == 4, "wgp_status_v2.claimed_unmatched moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, secondary_scope_asserted) == 248 && FIELD_SIZE(struct wgp_status_v2, secondary_scope_asserted) == 4, "wgp_status_v2.secondary_scope_asserted moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, search_bound_u) == 252 && FIELD_SIZE(struct wgp_status_v2, search_bound_u) == 4, "wgp_status_v2.search_bound_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, l_hint_cap_u) == 256 && FIELD_SIZE(struct wgp_status_v2, l_hint_cap_u) == 4, "wgp_status_v2.l_hint_cap_u moved");
WG_STATIC_ASSERT(offsetof(struct wgp_status_v2, reserved) == 260 && FIELD_SIZE(struct wgp_status_v2, reserved) == 12, "wgp_status_v2.reserved moved");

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

// The DPLPMTUD records and entry points, referenced the same way.
const void *wg_ffi_layout_check_pmtu_anchor(int which);
const void *wg_ffi_layout_check_pmtu_anchor(int which)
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
