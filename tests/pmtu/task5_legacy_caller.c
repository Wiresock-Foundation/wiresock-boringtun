// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
//
// An old C caller: built against the BASE commit's wireguard_ffi.h (the
// conformance runner extracts it) and linked against the candidate library,
// it drives two never-attached tunnels through the legacy API only --
// handshake, data in both directions and one _ex call -- to show the new
// library is binary-compatible with callers that predate DPLPMTUD.

#include "wireguard_ffi.h"

#include <stdio.h>
#include <string.h>

static int fail(const char *what, struct wireguard_result r)
{
    printf("{\"result\":\"FAILED\",\"step\":\"%s\",\"op\":%d,\"size\":%zu}\n", what, r.op,
           r.size);
    return 1;
}

int main(void)
{
    struct x25519_key sa = x25519_secret_key(), sb = x25519_secret_key();
    struct x25519_key pa = x25519_public_key(sa), pb = x25519_public_key(sb);
    const char *ka = x25519_key_to_base64(sa), *kb = x25519_key_to_base64(sb);
    const char *qa = x25519_key_to_base64(pa), *qb = x25519_key_to_base64(pb);
    struct wireguard_tunnel *a = new_tunnel(ka, qb, NULL, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0);
    struct wireguard_tunnel *b = new_tunnel(kb, qa, NULL, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!a || !b) {
        printf("{\"result\":\"FAILED\",\"step\":\"new_tunnel\"}\n");
        return 1;
    }
    static uint8_t x[MAX_WIREGUARD_PACKET_SIZE], y[MAX_WIREGUARD_PACKET_SIZE];
    struct wireguard_result r = wireguard_force_handshake(a, x, sizeof x);
    if (r.op != WRITE_TO_NETWORK)
        return fail("initiation", r);
    r = wireguard_read(b, x, (uint32_t)r.size, y, sizeof y);
    if (r.op != WRITE_TO_NETWORK)
        return fail("response", r);
    r = wireguard_read(a, y, (uint32_t)r.size, x, sizeof x);
    if (r.op != WRITE_TO_NETWORK)
        return fail("keepalive", r);
    r = wireguard_read(b, x, (uint32_t)r.size, y, sizeof y);
    if (r.op != WIREGUARD_DONE)
        return fail("keepalive accepted", r);
    uint8_t pkt[100] = {0x45, 0, 0, 100, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 9, 0, 1, 10, 9, 0, 2};
    // A valid IPv4 header checksum.
    uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2)
        sum += (uint32_t)(pkt[i] << 8 | pkt[i + 1]);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    pkt[10] = (uint8_t)(~sum >> 8);
    pkt[11] = (uint8_t)~sum;
    struct wireguard_packet_info info;
    memset(&info, 0, sizeof info);
    info.size = sizeof info;
    r = wireguard_write_ex(a, pkt, sizeof pkt, x, sizeof x, &info);
    if (r.op != WRITE_TO_NETWORK || info.written_size != 48)
        return fail("write_ex", r);
    r = wireguard_read(b, x, (uint32_t)r.size, y, sizeof y);
    if (r.op != WRITE_TO_TUNNEL_IPV4 || r.size != sizeof pkt || memcmp(y, pkt, sizeof pkt))
        return fail("delivered", r);
    struct stats st = wireguard_stats(a);
    printf("{\"result\":\"PASS\",\"tx_bytes\":%zu,\"op_seq\":%u,\"packet_info_size\":%zu}\n",
           st.tx_bytes, info.op_seq_lo, sizeof(struct wireguard_packet_info));
    x25519_key_to_str_free(ka);
    x25519_key_to_str_free(kb);
    x25519_key_to_str_free(qa);
    x25519_key_to_str_free(qb);
    tunnel_free(a);
    tunnel_free(b);
    return 0;
}
