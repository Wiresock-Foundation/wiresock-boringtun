// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
//
// TEST-ONLY JNI shim for tests/pmtu/task5_jni_guard.sh. It is not part of
// the library and adds no JNI API to it: it lets a JVM test attach a
// DPLPMTUD context, through the exported C API, to a tunnel the library's
// own JNI door created, so the JNI aliases can be observed refusing while
// attached and recovering after destroy.

#include <jni.h>
#include <string.h>

#include "wireguard_ffi.h"

static struct wgp_hdr hdr(uint32_t size)
{
    struct wgp_hdr h;
    memset(&h, 0, sizeof h);
    h.struct_size = size;
    h.abi_version = WGP_ABI_VERSION;
    return h;
}

// Returns the context pointer, or the negated create result (<= 0).
JNIEXPORT jlong JNICALL Java_com_cloudflare_app_boringtun_PmtuGuardJNI_attach(JNIEnv *env,
                                                                               jclass cls,
                                                                               jlong tunnel)
{
    (void)env;
    (void)cls;
    struct wgp_config_v1 c;
    struct wgp_path_v1 p;
    memset(&c, 0, sizeof c);
    memset(&p, 0, sizeof p);
    c.hdr = hdr(sizeof c);
    c.policy = WGP_POLICY_PREFERRED;
    c.family = WGP_FAMILY_IPV4;
    c.host_features = 7;
    c.profile_id = WGP_PROFILE_1;
    p.hdr = hdr(sizeof p);
    p.path_generation.lo = 1;
    p.profile_generation.lo = 1;
    p.hard_u = 1472;
    p.ip_header_bytes = 20;
    p.qualification_bits = 31;
    p.family = WGP_FAMILY_IPV4;
    struct wgp_u64 now = {1, 0};
    wireguard_pmtu_v1 *ctx = NULL;
    int32_t r = wireguard_pmtu_create_v1((const struct wireguard_tunnel *)(intptr_t)tunnel, &c,
                                         &p, now, &ctx);
    return r == WGP_OK ? (jlong)(intptr_t)ctx : -(jlong)r;
}

// The same through the version 2 entry point; `tier` is a WGP_SEC_TIER_*.
JNIEXPORT jlong JNICALL Java_com_cloudflare_app_boringtun_PmtuGuardJNI_attachV2(JNIEnv *env,
                                                                                 jclass cls,
                                                                                 jlong tunnel,
                                                                                 jint tier)
{
    (void)env;
    (void)cls;
    struct wgp_config_v2 c;
    struct wgp_credential_v2 k;
    struct wgp_path_v1 p;
    memset(&c, 0, sizeof c);
    memset(&k, 0, sizeof k);
    memset(&p, 0, sizeof p);
    c.hdr = hdr(sizeof c);
    c.hdr.abi_version = 2;
    c.policy = WGP_POLICY_PREFERRED;
    c.family = WGP_FAMILY_IPV4;
    c.host_features = tier ? 15 : 7;
    c.profile_id = WGP_PROFILE_1;
    if (tier) {
        static const uint8_t target[4] = {10, 77, 0, 1}, source[4] = {10, 77, 0, 2};
        c.secondary_tier = (uint32_t)tier;
        c.secondary_scope = WGP_SEC_SCOPE_TUNNEL_HOST;
        c.inner_family = WGP_FAMILY_IPV4;
        c.target_port = tier == WGP_SEC_TIER_R ? 4797 : 0;
        memcpy(c.target_address, target, sizeof target);
        memcpy(c.source_address, source, sizeof source);
    }
    k.hdr = hdr(sizeof k);
    k.hdr.abi_version = 2;
    k.key_id = 7;
    memset(k.secret, 0x5a, sizeof k.secret); // test only
    p.hdr = hdr(sizeof p);
    p.path_generation.lo = 1;
    p.profile_generation.lo = 1;
    p.hard_u = 1472;
    p.ip_header_bytes = 20;
    p.qualification_bits = 31;
    p.family = WGP_FAMILY_IPV4;
    struct wgp_u64 now = {1, 0};
    wireguard_pmtu_v1 *ctx = NULL;
    int32_t r = wireguard_pmtu_create_v2((const struct wireguard_tunnel *)(intptr_t)tunnel, &c,
                                         tier == WGP_SEC_TIER_R ? &k : NULL, &p, now, &ctx);
    return r == WGP_OK ? (jlong)(intptr_t)ctx : -(jlong)r;
}

JNIEXPORT jint JNICALL Java_com_cloudflare_app_boringtun_PmtuGuardJNI_statusV2(JNIEnv *env,
                                                                               jclass cls,
                                                                               jlong ctx)
{
    (void)env;
    (void)cls;
    struct wgp_status_v2 s;
    memset(&s, 0, sizeof s);
    s.hdr = hdr(sizeof s);
    s.hdr.abi_version = 2;
    struct wgp_u64 now = {2, 0};
    int32_t r = wireguard_pmtu_status_v2((wireguard_pmtu_v1 *)(intptr_t)ctx, now, &s);
    return r == WGP_OK ? (jint)s.state : (jint)r - 100;
}

JNIEXPORT jint JNICALL Java_com_cloudflare_app_boringtun_PmtuGuardJNI_status(JNIEnv *env,
                                                                             jclass cls,
                                                                             jlong ctx)
{
    (void)env;
    (void)cls;
    struct wgp_status_v1 s;
    memset(&s, 0, sizeof s);
    s.hdr = hdr(sizeof s);
    struct wgp_u64 now = {2, 0};
    int32_t r = wireguard_pmtu_status_v1((wireguard_pmtu_v1 *)(intptr_t)ctx, now, &s);
    return r == WGP_OK ? (jint)s.state : (jint)r - 100;
}

JNIEXPORT void JNICALL Java_com_cloudflare_app_boringtun_PmtuGuardJNI_destroy(JNIEnv *env,
                                                                              jclass cls,
                                                                              jlong ctx)
{
    (void)env;
    (void)cls;
    wireguard_pmtu_destroy_v1((wireguard_pmtu_v1 *)(intptr_t)ctx);
}
