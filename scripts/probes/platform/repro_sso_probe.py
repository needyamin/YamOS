#!/usr/bin/env python3
"""Phase 6 gate (`make verify-repro-sso`):
  - Runs `scripts/release/verify_reproducible.py --two-host` (2 isolated build
    environments -> bit-for-bit identical hashes + SLSA v1.0 L3 provenance).
  - Starts a real host TLS LDAPS simulator responding with LDAPv3 BindResponse
    success (`0x61`, resultCode=0).
  - Boots YamOS QEMU and runs `/bin/yamfleetd --auth-drill --ldaps-host 10.0.2.2
    --ldaps-port <port>`.
  - Asserts OIDC + SAML2 + FIDO2 + PKI X.509 + LDAPS + short-lived SSH cert
    all PASS, expired/tampered rejected, static passwords blocked, 0 faults.
"""
from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]")


def start_ldaps_sim(cert_path: str, key_path: str, binds: list[int]):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                cli, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(cli, server_side=True) as tls:
                    req = tls.recv(512)
                    if len(req) >= 7 and 0x60 in req:
                        binds.append(1)
                        # LDAPv3 BindResponse (messageID=1, resultCode=success(0))
                        rsp = bytes([0x30, 0x0C, 0x02, 0x01, 0x01, 0x61, 0x07,
                                     0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00])
                        tls.sendall(rsp)
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=serve, daemon=True).start()
    return port, stop, srv


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[REPRO-SSO] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    # 1. Two-host isolated reproducible build + SLSA v1.0 L3 provenance check
    # Run with --skip-repro if caller already verified to save time? No, always run!
    r_rep = subprocess.run([sys.executable, os.path.join(REPO, "scripts/release/verify_reproducible.py"), "--two-host"],
                           cwd=REPO, capture_output=True, text=True)
    rep_line = next((l.strip() for l in (r_rep.stdout + r_rep.stderr).splitlines() if "TWO_HOST" in l or "FAIL" in l), "")
    rec("two_host_reproducible_slsa_l3", r_rep.returncode == 0 and "TWO_HOST PASS" in rep_line,
        rep_line or f"rc={r_rep.returncode}")

    # 2. LDAPS + OIDC + SAML2 + FIDO2 + PKI X.509 + ephemeral SSH cert drill
    binds: list[int] = []
    ldaps_port, stop_ev, srv_sock = start_ldaps_sim(
        os.path.join(REPO, "build/net/yamos-server.crt"),
        os.path.join(REPO, "build/net/yamos-server.key"),
        binds,
    )
    iso = os.path.join(REPO, "build/yamkernel.iso")
    disk = os.path.join(REPO, "build/yamos-fat32.disk")
    sock = os.path.join(tempfile.gettempdir(), f"yamos_sso_{os.getpid()}.sock")
    log_path = os.path.join(REPO, "build/repro_sso_probe.log")
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-m", "512M", "-smp", "2", "-display", "none",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    boot_ok = False
    out = full_log = ""
    try:
        with SerialVM(qargs, sock, log_path) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                out = vm.run_cmd(
                    f"run /bin/yamfleetd --auth-drill --ldaps-host 10.0.2.2 --ldaps-port {ldaps_port}",
                    wait_marker="[YAMFLEETD] AUTH_DRILL ", timeout_s=45.0,
                )
            full_log = strip_ansi(vm.snapshot())
    finally:
        stop_ev.set()
        srv_sock.close()

    aline = next((l.strip() for l in out.splitlines() if "[YAMFLEETD] AUTH_DRILL" in l), "missing")
    rec("boot_clean", boot_ok, "booted" if boot_ok else "timeout")
    rec("sso_fido2_pki_ssh_cert_pass", "[YAMFLEETD] AUTH_DRILL PASS" in aline, aline)
    rec("ldaps_bind_received", bool(binds), f"binds={len(binds)}")
    bad = [m for m in BAD if m in full_log]
    rec("no_kernel_faults", not bad, "0 faults" if not bad else "found: " + ",".join(bad))

    dt = time.monotonic() - t0
    write_reports("verify-repro-sso", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[REPRO-SSO] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
