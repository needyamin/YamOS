#!/usr/bin/env bash
set -euo pipefail

# Host helper to build all Spid3r Phase 2 artifacts for YamOS:
#   - build/kernel/spid3r_khelper.o   (--profile=kernel --release --emit-obj)
#   - build/spid3r-{hello,svc,ipc-test,simd-test}.elf
# Requires: SPID3R (spid3r binary with native feature) and build/sysroot/lib/{crt0.o,libyam_pal.a,libspid3r_lang.a,yamos.ld}.

SPID3R_BIN="${SPID3R:-spid3r}"
SYSROOT_DIR="${YAMOS_SYSROOT:-build/sysroot}"

mkdir -p build/kernel build

echo "[SPID3R-R0] Building Ring-0 kernel helper (--profile=kernel)..."
"$SPID3R_BIN" build src/kernel/spid3r_khelper.matrix \
    --target x86_64-unknown-yamos --profile=kernel --release --emit-obj \
    -o build/kernel/spid3r_khelper.o

echo "[SPID3R-R3] Building Ring-3 YamOS applications (--sysroot $SYSROOT_DIR)..."
"$SPID3R_BIN" build src/os/apps/spid3r_hello.matrix --target x86_64-unknown-yamos --sysroot "$SYSROOT_DIR" --release -o build/spid3r-hello.elf
"$SPID3R_BIN" build src/os/apps/spid3r_svc.matrix --target x86_64-unknown-yamos --sysroot "$SYSROOT_DIR" --release -o build/spid3r-svc.elf
"$SPID3R_BIN" build src/os/apps/spid3r_ipc_test.matrix --target x86_64-unknown-yamos --sysroot "$SYSROOT_DIR" --release -o build/spid3r-ipc-test.elf
"$SPID3R_BIN" build src/os/apps/spid3r_simd_test.matrix --target x86_64-unknown-yamos --sysroot "$SYSROOT_DIR" --release -o build/spid3r-simd-test.elf

echo "[SPID3R] All Phase 2 Ring-0 and Ring-3 targets built."
