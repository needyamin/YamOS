#!/usr/bin/env bash
# ============================================================================
# Phase 7 stage C â€” prove the console listener on 2323 actually speaks TLS.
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

# NIC under test. `make verify-tls` runs e1000; `make verify-tls-virtio` sets
# YAMOS_NIC=virtio-net and runs the identical probe on the other driver. The
# probe asserts that the expected driver is the one that bound, so a run can
# never pass on the wrong NIC.
NIC=${YAMOS_NIC:-e1000}
case "$NIC" in
    e1000)      NIC_ARGS="-device e1000,netdev=net0" ;;
    virtio-net) NIC_ARGS="-device virtio-net-pci,netdev=net0" ;;
    *) echo "[TLS-PROBE] unknown YAMOS_NIC=$NIC (want e1000 or virtio-net)"; exit 1 ;;
esac

fail=0
T0=$(date +%s)
REPORT_CHECKS=()
say() { echo "  $*"; }
miss() { echo "  MISSING: $*"; fail=1; }
rec_check() { REPORT_CHECKS+=(--check "$1=$2:$3"); }

if [ ! -f "$CERT" ]; then
    echo "[TLS-PROBE] $CERT is absent - run make first"
    exit 1
fi

echo "[TLS-PROBE] NIC: $NIC"

rm -f "$LOG" "$OUT" "$HS"

# The guest serves whatever /etc/yamos holds, and that copy is written only when
# absent. A disk image seeded by an earlier build would carry a certificate this
# build no longer has, so drop the pair and let init re-seed from the embedded
# one. That keeps the probe testing the certificate that was just generated.
if command -v mdel >/dev/null 2>&1; then
    mdel -i "$DISK" ::/etc/yamos/server.crt >/dev/null 2>&1 || true
    mdel -i "$DISK" ::/etc/yamos/server.key >/dev/null 2>&1 || true
    # Port 2323 telnetd is retired/disabled by default in Phase 8; opt in only for legacy P7 verify-tls*.
    mmd -i "$DISK" ::/etc >/dev/null 2>&1 || true
    mmd -i "$DISK" ::/etc/yamos >/dev/null 2>&1 || true
    printf 'telnetd=1\n' > build/tls-probe-services.conf
    mcopy -o -i "$DISK" build/tls-probe-services.conf ::/etc/yamos/services.conf >/dev/null 2>&1 || true
fi

qemu-system-x86_64 \
    -cdrom build/yamkernel.iso \
    -drive file=$DISK,format=raw,if=none,id=vd0 \
    -device virtio-blk-pci,drive=vd0 \
    -serial file:"$LOG" \
    -display none \
    -netdev user,id=net0,hostfwd=tcp::2323-:2323 \
    $NIC_ARGS \
    -m 512M -smp 2 -boot d -no-reboot -no-shutdown &
QEMU_PID=$!

cleanup() {
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
    if command -v mcopy >/dev/null 2>&1; then
        printf 'telnetd=0\n' > build/tls-probe-services.conf
        mcopy -o -i "$DISK" build/tls-probe-services.conf ::/etc/yamos/services.conf >/dev/null 2>&1 || true
        rm -f build/tls-probe-services.conf
    fi
}
trap cleanup EXIT

# telnetd opens the port before DHCP finishes, so wait for an address rather
# than for the listen line: forwarding to a guest with no IP goes nowhere.
for _ in $(seq 1 240); do
    if grep -q "dhcpd: leased" "$LOG" 2>/dev/null && grep -q "Clock probe PASS" "$LOG" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        echo "[TLS-PROBE] qemu exited during boot"
        exit 1
    fi
    sleep 0.5
done
grep -q "dhcpd: leased" "$LOG" || { echo "[TLS-PROBE] guest never got a lease"; exit 1; }

echo "[TLS-PROBE] Assertions:"

# --- 0. the driver under test is the one that bound ---------------------------
# Without this, a run could pass while the other NIC served the traffic, which
# would make the whole exercise meaningless.
if grep -q "nic bound: $NIC" "$LOG"; then
    say "ok: net stack bound $NIC"
    rec_check "nic_bound_$NIC" PASS "ok"
else
    miss "driver bind line for $NIC (bound: $(grep -o 'nic bound: .*' "$LOG" | head -n1))"
    rec_check "nic_bound_$NIC" FAIL "wrong or missing NIC"
fi

# --- 1. a real client completes a verified handshake -------------------------
# s_client writes the session summary (protocol, cipher, verify result) to
# stdout and only the certificate-chain trace to stderr, so both are checked.
( sleep 1; printf 'ver\n'; sleep 5 ) | timeout 30 openssl s_client \
    -connect 127.0.0.1:2323 \
    -servername yamos.local \
    -CAfile "$CERT" \
    -verify_return_error \
    > "$OUT" 2> "$HS"
rc=$?

if grep -q "Verify return code: 0 (ok)" "$OUT"; then
    say "ok: peer certificate verified against $(basename "$CERT")"
    rec_check "tls_verify_cert" PASS "ok"
else
    miss "certificate verification (rc=$rc)"
    rec_check "tls_verify_cert" FAIL "rc=$rc"
fi

if grep -q "verify return:1" "$HS"; then
    say "ok: $(grep -m1 '^depth=' "$HS")"
fi

neg=$(grep -oE "New, TLSv1\.[0-9], Cipher is [A-Z0-9_-]+" "$OUT" | head -n1)
if [ -n "$neg" ]; then
    say "ok: negotiated ${neg#New, }"
    rec_check "tls_protocol" PASS "${neg#New, }"
else
    miss "TLS protocol line in the handshake output"
    rec_check "tls_protocol" FAIL "missing"
fi

# --- 2. the console answered through the tunnel ------------------------------
# `ver` prints YAMOS_VERSION_LINE ("YamOS v<version>"), so match the name and the
# " v" separator and leave the version number out: the header is the single
# source of truth for that and a probe must not duplicate it. This assertion
# used to look for the retired "YamKernel" brand and failed for that reason
# alone, on every NIC, while the console was in fact replying correctly.
if grep -q "YamOS v" "$OUT"; then
    say "ok: console replied over TLS ($(grep -m1 'YamOS v' "$OUT" | tr -s ' '))"
    rec_check "tls_console_reply" PASS "ok"
else
    miss "console reply over TLS"
    rec_check "tls_console_reply" FAIL "missing"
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
if printf '%s' "$plain" | grep -q "YamOS v"; then
    miss "plaintext client was served a console (fallback leaked)"
    rec_check "tls_reject_plaintext" FAIL "leaked console"
else
    say "ok: plaintext client got no console"
    rec_check "tls_reject_plaintext" PASS "ok"
fi

# --- 4. no kernel faults or [ FAIL ] lines in serial log ---------------------
faults=0
for bad in "PANIC" "Kernel EXCEPTION" "[ FAIL ]"; do
    n=$(grep -cF "$bad" "$LOG" 2>/dev/null || true)
    if [ "$n" -ne 0 ]; then
        miss "unexpected '$bad' x$n in $LOG"
        faults=$((faults + n))
    fi
done
if [ "$faults" -eq 0 ]; then
    say "ok: zero PANIC/EXCEPTION/[ FAIL ] lines in $LOG"
    rec_check "tls_no_faults" PASS "ok"
else
    rec_check "tls_no_faults" FAIL "faults=$faults"
fi

T1=$(date +%s)
python3 scripts/lib/test_report.py --suite "verify-tls-$NIC" --duration "$((T1 - T0))" --out-dir build "${REPORT_CHECKS[@]}"

echo
if [ "$fail" -eq 0 ]; then
    echo "[TLS-PROBE] PASS"
else
    echo "[TLS-PROBE] FAILED"
    echo "  handshake stderr: $(pwd)/$HS"
fi
exit "$fail"
