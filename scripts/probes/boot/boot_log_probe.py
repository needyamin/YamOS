#!/usr/bin/env python3
"""Strict boot-log verification for YamOS (zero || true masking)."""
import argparse
import codecs
import os
import re
import select
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.lib.test_report import write_reports

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

REQUIRED_PATTERNS = [
    "Process ABI probe PASS",
    "Orphan cleanup probe PASS",
    "Rename probe PASS",
    "Clock probe PASS",
    "[PMM] Zone audit 1000-cycle stress: PASS",
    "[KPRINTF] Precision/width self-test: PASS",
    "[KSYMS] Symbol resolution self-test: PASS",
    "[CLOCK] Monotonic/realtime self-test: PASS",
    "[ABI] Syscall -ENOSYS contract self-test: PASS",
    "[SEC-BOOT] Ed25519-signed modules.manifest verified",
    "[SEC-AUDIT] KASLR=",
    "[AUDIT] SHA-256 hash-chain + signed Merkle checkpoint self-test: PASS",
    "[AUTHD] auth_channel ready",
    "[YAMSSH] SSHv2 server listening on 0.0.0.0:22",
    "[MTLS-ADMIN] mutual-TLS admin API listening on 0.0.0.0:8443",
    "httpd: serving /status on port",
    "dhcpd: leased",
    "TLS",
]

SERVICE_MANIFEST_PATH = os.path.join(REPO, "src", "os", "bin", "services_manifest.def")


def load_service_manifest(path: str = SERVICE_MANIFEST_PATH):
    """Parse YAM_SERVICE(name, fn, autostart) tuples from the single-source manifest."""
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            m = re.match(r'\s*YAM_SERVICE\(\s*"([^"]+)"\s*,\s*([A-Za-z0-9_]+)\s*,\s*(true|false)\s*\)', line)
            if m:
                entries.append((m.group(1), m.group(2), m.group(3) == "true"))
    if not entries:
        raise ValueError(f"No YAM_SERVICE entries found in {path}")
    return entries

FORBIDDEN_PATTERNS = [
    "PANIC",
    "Kernel EXCEPTION",
    "[LOCKDEP]",
    "[ FAIL ]",
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nic", default=os.environ.get("NIC", "e1000"))
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--log", default=os.path.join(REPO, "build/verify.log"))
    ap.add_argument("--smp", default="2")
    ap.add_argument("--mem", default="512M")
    ap.add_argument("--cpu", default="")
    ap.add_argument("--accel", default="")
    ap.add_argument("--expect-extra", default=os.environ.get("VERIFY_EXTRA_PATTERN", ""))
    args = ap.parse_args()

    if args.nic == "virtio-net":
        nic_args = ["-device", "virtio-net-pci,netdev=net0"]
    elif args.nic == "e1000":
        nic_args = ["-device", "e1000,netdev=net0"]
    else:
        print(f"[VERIFY] Unknown NIC '{args.nic}'", file=sys.stderr)
        return 1

    sock_path = f"/tmp/yamos-verify-log-{os.getpid()}.sock"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    qemu = [
        "qemu-system-x86_64",
        "-cdrom", args.iso,
        "-drive", f"file={args.disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-serial", f"unix:{sock_path},server=on,wait=off",
        "-display", "none",
        "-netdev", "user,id=net0",
        *nic_args,
        "-m", args.mem,
        "-smp", args.smp,
        *(["-cpu", args.cpu] if args.cpu else []),
        *(["-accel", args.accel] if args.accel else []),
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]

    manifest = load_service_manifest()
    enabled_svcs = [name for name, _, auto in manifest if auto]
    skipped_svcs = [name for name, _, auto in manifest if not auto]
    total_svcs = len(manifest)
    expected_ready = f"System ready - {len(enabled_svcs)}/{total_svcs} services started"
    expected_manifest = (
        f"[INIT] Services manifest: started={len(enabled_svcs)} "
        f"skipped={len(skipped_svcs)} failed=0 total={total_svcs}"
    )

    required = list(REQUIRED_PATTERNS)
    required.append(expected_manifest)
    required.append(expected_ready)
    for name in enabled_svcs:
        required.append(f"[  OK  ] Started {name}")
    for name in skipped_svcs:
        required.append(f"[ SKIP ] {name} (disabled in services.conf)")
    if args.expect_extra:
        required.append(args.expect_extra)

    t0 = time.monotonic()
    print(f"[VERIFY] Running bounded QEMU boot ({args.nic}) -> {args.log}")
    proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    exited_early = False
    early_rc = 0
    qemu_stderr = ""
    text = ""
    timed_out = False
    sock = None
    dec = codecs.getincrementaldecoder("utf-8")("replace")

    try:
        sock_deadline = t0 + 10.0
        while not os.path.exists(sock_path) and time.monotonic() < sock_deadline:
            rc = proc.poll()
            if rc is not None:
                exited_early = True
                early_rc = rc
                break
            time.sleep(0.05)

        if not exited_early and os.path.exists(sock_path):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(sock_path)
            sock.setblocking(False)

            deadline = t0 + args.timeout
            while time.monotonic() < deadline:
                r, _, _ = select.select([sock], [], [], 0.2)
                if r:
                    try:
                        chunk = sock.recv(65536)
                    except (BlockingIOError, ConnectionResetError):
                        chunk = b""
                    if chunk:
                        text += dec.decode(chunk)

                if all(p in text for p in required):
                    break
                if any(b in text for b in FORBIDDEN_PATTERNS):
                    # Allow 1s more to flush the full exception/backtrace before stopping.
                    flush_end = time.monotonic() + 1.0
                    while time.monotonic() < flush_end:
                        r2, _, _ = select.select([sock], [], [], 0.1)
                        if r2:
                            try:
                                c2 = sock.recv(65536)
                            except BlockingIOError:
                                c2 = b""
                            if c2:
                                text += dec.decode(c2)
                    break

                rc = proc.poll()
                if rc is not None:
                    exited_early = True
                    early_rc = rc
                    break
            else:
                timed_out = True
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                _, err_bytes = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, err_bytes = proc.communicate()
        else:
            _, err_bytes = proc.communicate()
        qemu_stderr = (err_bytes or b"").decode("utf-8", "replace").strip()
        if os.path.exists(sock_path):
            try:
                os.unlink(sock_path)
            except OSError:
                pass

    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    with open(args.log, "w", encoding="utf-8") as f:
        f.write(text)

    duration_s = time.monotonic() - t0
    checks = []
    fail = False

    checks.append({
        "name": "qemu_boot_alive",
        "passed": not exited_early,
        "detail": f"QEMU exited early rc={early_rc}: {qemu_stderr}" if exited_early else "ok",
    })
    if exited_early:
        fail = True

    checks.append({
        "name": "boot_within_timeout",
        "passed": not timed_out,
        "detail": f"Timed out after {args.timeout}s" if timed_out else f"completed in {duration_s:.2f}s",
    })
    if timed_out:
        fail = True

    print("[VERIFY] Assertions:")
    for pat in required:
        cnt = text.count(pat)
        ok = cnt > 0
        checks.append({
            "name": f"require:{pat}",
            "passed": ok,
            "detail": f"count={cnt}",
        })
        if ok:
            print(f"  ok x{cnt}: {pat}")
        else:
            print(f"  MISSING: {pat}")
            fail = True

    for bad in FORBIDDEN_PATTERNS:
        cnt = text.count(bad)
        ok = cnt == 0
        checks.append({
            "name": f"forbid:{bad}",
            "passed": ok,
            "detail": f"count={cnt}",
        })
        if not ok:
            print(f"  UNEXPECTED x{cnt}: {bad}")
            fail = True

    svc_matches = re.findall(r"System ready - \d+/\d+ services started", text)
    svc = svc_matches[-1] if svc_matches else ""
    svc_ok = svc == expected_ready
    checks.append({
        "name": "services_summary",
        "passed": svc_ok,
        "detail": svc or f"expected '{expected_ready}'",
    })
    print(f"  services: {svc or 'not reported'} (expected: {expected_ready}; skipped: {', '.join(skipped_svcs)})")
    if not svc_ok:
        fail = True

    write_reports("verify-log", checks, duration_s, os.path.join(REPO, "build"))

    if fail:
        print("[VERIFY] FAILED")
        return 1
    print("[VERIFY] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
