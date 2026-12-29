#!/usr/bin/env bash
# Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# TEST-ONLY: the DPLPMTUD attachment guard through a real JVM.
#
#   bash tests/pmtu/task5_jni_guard.sh [--target-dir DIR]
#
# Builds the cdylib with jni-bindings, a test-only JNI shim that attaches a
# version 1 or version 2 context through the exported C API
# (tests/pmtu/jni/pmtu_guard_shim.c), and
# runs tests/pmtu/jni/.../PmtuGuardJNI.java with -Xcheck:jni against the
# library's own JNI aliases. Nothing here adds a JNI API to the library.
# Needs a JDK (javac, java, jni.h), gcc and cargo. Linux only.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
while [ $# -gt 0 ]; do
  case "$1" in
    --target-dir) TARGET="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
for t in javac java gcc cargo; do
  command -v "$t" >/dev/null || { echo "$t not found" >&2; exit 2; }
done
JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
[ -f "$JAVA_HOME/include/jni.h" ] || { echo "jni.h not found under $JAVA_HOME" >&2; exit 2; }

echo "==> building the cdylib with jni-bindings into $TARGET"
CARGO_TARGET_DIR="$TARGET" cargo +stable build --locked -p boringtun --features jni-bindings
LIBDIR="$TARGET/debug"
[ -f "$LIBDIR/libboringtun.so" ] || { echo "no $LIBDIR/libboringtun.so" >&2; exit 1; }
sha256sum "$LIBDIR/libboringtun.so"

OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
echo "==> building the test-only shim"
gcc -std=c11 -Wall -Wextra -Werror -shared -fPIC \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -Iboringtun/src \
  tests/pmtu/jni/pmtu_guard_shim.c -L"$LIBDIR" -Wl,-rpath,"$LIBDIR" -lboringtun \
  -o "$OUT/libpmtuguardshim.so"

echo "==> compiling the JVM case"
javac -d "$OUT" boringtun/tests/jni/com/cloudflare/app/boringtun/BoringTunJNI.java \
  tests/pmtu/jni/com/cloudflare/app/boringtun/PmtuGuardJNI.java

echo "==> running against $(java -version 2>&1 | head -1)"
java -Xcheck:jni -Djava.library.path="$LIBDIR:$OUT" -cp "$OUT" \
  com.cloudflare.app.boringtun.PmtuGuardJNI
