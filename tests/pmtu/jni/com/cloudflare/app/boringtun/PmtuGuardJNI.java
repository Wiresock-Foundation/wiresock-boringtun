// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
package com.cloudflare.app.boringtun;

import java.nio.ByteBuffer;

/**
 * TEST-ONLY JVM case for the DPLPMTUD attachment guard (task5_jni_guard.sh).
 *
 * The library offers no JNI PMTU API. This case uses the library's own JNI
 * door ({@link BoringTunJNI}) to create and drive tunnels, and a test-only
 * native shim (pmtu_guard_shim.c, linked to the exported C API) to attach a
 * context to one of them. While attached, every JNI alias must translate the
 * refusal through its existing mapping -- op WIREGUARD_ERROR (2), size 20 --
 * and after destroy the same tunnel must work again. The same holds for a
 * context of the version 2 entry point, whatever its secondary tier.
 */
public final class PmtuGuardJNI {
    static {
        System.loadLibrary("boringtun");
        System.loadLibrary("pmtuguardshim");
    }

    static native long attach(long tunnel);
    static native long attachV2(long tunnel, int tier);
    static native int status(long ctx);
    static native int statusV2(long ctx);
    static native void destroy(long ctx);

    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) {
            failures++;
        }
    }

    /** `tier` -1: a version 1 context; 0, 2, 3: version 2, none/R/I. */
    private static void guard(int tier) {
        System.out.println("-- " + (tier < 0 ? "version 1 context" : "version 2 context, tier " + tier));
        byte[] sa = BoringTunJNI.x25519_secret_key();
        byte[] sb = BoringTunJNI.x25519_secret_key();
        String ka = BoringTunJNI.x25519_key_to_base64(sa);
        String kb = BoringTunJNI.x25519_key_to_base64(sb);
        String pa = BoringTunJNI.x25519_key_to_base64(BoringTunJNI.x25519_public_key(sa));
        String pb = BoringTunJNI.x25519_key_to_base64(BoringTunJNI.x25519_public_key(sb));
        long a = BoringTunJNI.new_tunnel(ka, pb, null, (short) 0, 1);
        long b = BoringTunJNI.new_tunnel(kb, pa, null, (short) 0, 2);
        check(a != 0 && b != 0, "tunnels created through the JNI door");

        long ctx = tier < 0 ? attach(a) : attachV2(a, tier);
        check(ctx > 0, "a context attached through the C API (create result " + (ctx > 0 ? 0 : -ctx) + ")");
        check((tier < 0 ? status(ctx) : statusV2(ctx)) == 1, "the attached context reports the capability state");
        if (tier >= 0) {
            check(status(ctx) == -102, "a version 1 status of it is refused");
        }

        ByteBuffer dst = ByteBuffer.allocateDirect(2048);
        ByteBuffer op = ByteBuffer.allocateDirect(1);
        byte[] pkt = new byte[100];
        pkt[0] = 0x45;

        int size = BoringTunJNI.wireguard_write(a, pkt, pkt.length, dst, 2048, op);
        check(op.get(0) == 2 && size == 20, "JNI wireguard_write refused with error 20 (op " + op.get(0) + ", size " + size + ")");
        size = BoringTunJNI.wireguard_read(a, new byte[148], 148, dst, 2048, op);
        check(op.get(0) == 2 && size == 20, "JNI wireguard_read refused with error 20 (op " + op.get(0) + ", size " + size + ")");
        size = BoringTunJNI.wireguard_tick(a, dst, 2048, op);
        check(op.get(0) == 2 && size == 20, "JNI wireguard_tick refused with error 20 (op " + op.get(0) + ", size " + size + ")");

        // The other, unattached tunnel is unaffected.
        size = BoringTunJNI.wireguard_write(b, pkt, pkt.length, dst, 2048, op);
        check(op.get(0) == 1 && size == 148, "an unattached tunnel still starts its handshake");

        destroy(ctx);
        size = BoringTunJNI.wireguard_write(a, pkt, pkt.length, dst, 2048, op);
        check(op.get(0) == 1 && size == 148, "after destroy the same tunnel is legacy again (op " + op.get(0) + ", size " + size + ")");
    }

    public static void main(String[] args) {
        for (int tier : new int[] {-1, 0, 2, 3}) {
            guard(tier);
        }
        if (failures != 0) {
            System.out.println(failures + " FAILED");
            System.exit(1);
        }
        System.out.println("all JNI guard checks passed");
    }
}
