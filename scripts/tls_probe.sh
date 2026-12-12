#!/usr/bin/env bash
# ============================================================================
# Phase 7 stage C — prove the console listener on 2323 actually speaks TLS.
#
# verify-log cannot cover this: it boots without host forwarding, so no client
# ever reaches the port. This boots a second time with tcp::2323 forwarded and
# drives a real handshake with openssl.
#
# Runs inside the build container (qemu and openssl live there, not on the host).
# ============================================================================
set -u

LOG=build/tls-probe.log
OUT=build/tls-session.out
HS=build/tls-handshake.err
CERT=build/net/yamos-server.crt
DISK=build/yamos-fat32.disk

fail=0
say() { echo "  $*"; }
miss() { echo "  MISSING: $*"; fail=1; }

if [ ! -f "$CERT" ]; then
    echo "[TLS-PROBE] $CERT is absent - run make first"
    exit 1
fi

rm -f "$LOG" "$OUT" "$HS"

# The guest serves whatever /etc/yamos holds, and that copy is written only when
# absent. A disk image seeded by an earlier build would carry a certificate this
# build no longer has, so drop the pair and let init re-seed from the embedded
# one. That keeps the probe testing the certificate that was just generated.
if command -v mdel >/dev/null 2>&1; then
    mdel -i "$DISK" ::/etc/yamos/server.crt >/dev/null 2>&1 || true
    mdel -i "$DISK" ::/etc/yamos/server.key >/dev/null 2>&1 || true
fi

qemu-system-x86_64 \
    -cdrom build/yamkernel.iso \
    -drive file=$DISK,format=raw,if=none,id=vd0 \
    -device virtio-blk-pci,drive=vd0,disable-modern=on \
    -serial file:"$LOG" \
    -display none \
    -netdev user,id=net0,hostfwd=tcp::2323-:2323 \
    -device e1000,netdev=net0 \
    -m 256M -smp 2 -boot d -no-reboot -no-shutdown &
QEMU_PID=$!

cleanup() {
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
}
trap cleanup EXIT

# telnetd opens the port before DHCP finishes, so wait for an address rather
# than for the listen line: forwarding to a guest with no IP goes nowhere.
for _ in $(seq 1 240); do
    grep -q "dhcpd: leased" "$LOG" 2>/dev/null && break
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        echo "[TLS-PROBE] qemu exited during boot"
        exit 1
    fi
    sleep 0.5
done
grep -q "dhcpd: leased" "$LOG" || { echo "[TLS-PROBE] guest never got a lease"; exit 1; }

echo "[TLS-PROBE] Assertions:"

# --- 1. a real client completes a verified handshake -------------------------
# s_client writes the session summary (protocol, cipher, verify result) to
# stdout and only the certificate-chain trace to stderr, so both are checked.
( printf 'ver\n'; sleep 3 ) | timeout 30 openssl s_client \
    -connect 127.0.0.1:2323 \
    -servername yamos.local \
    -CAfile "$CERT" \
    -verify_return_error \
    > "$OUT" 2> "$HS"
rc=$?

if grep -q "Verify return code: 0 (ok)" "$OUT"; then
    say "ok: peer certificate verified against $(basename "$CERT")"
else
    miss "certificate verification (rc=$rc)"
fi

if grep -q "verify return:1" "$HS"; then
    say "ok: $(grep -m1 '^depth=' "$HS")"
fi

neg=$(grep -oE "New, TLSv1\.[0-9], Cipher is [A-Z0-9_-]+" "$OUT" | head -n1)
if [ -n "$neg" ]; then
    say "ok: negotiated ${neg#New, }"
else
    miss "TLS protocol line in the handshake output"
fi

# --- 2. the console answered through the tunnel ------------------------------
if grep -q "YamKernel" "$OUT"; then
    say "ok: console replied over TLS (ver -> YamKernel)"
else
    miss "console reply over TLS"
fi

# --- 3. a plaintext client is refused ----------------------------------------
# This is the security claim of stage C: no silent plaintext fallback.
plain=$(python3 - <<'PY' 2>/dev/null || true
import socket
try:
    s = socket.create_connection(("127.0.0.1", 2323), 5)
    s.sendall(b"ver\n")
    s.settimeout(3)
    try:
        data = s.recv(128)
    except Exception:
        data = b""
    print(data.decode("latin-1"))
except Exception:
    pass
PY
)
if printf '%s' "$plain" | grep -q "YamKernel"; then
    miss "plaintext client was served a console (fallback leaked)"
else
    say "ok: plaintext client got no console"
fi

echo
if [ "$fail" -eq 0 ]; then
    echo "[TLS-PROBE] PASS"
else
    echo "[TLS-PROBE] FAILED"
    echo "  handshake stderr: $(pwd)/$HS"
fi
exit "$fail"
