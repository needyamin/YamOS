#!/usr/bin/env python3
"""Phase 4 gate (`make verify-attestation`):
  - Launches `swtpm` + QEMU `tpm-crb` + host TLS SIEM collector.
  - Runs `/bin/yamattestd --attest-drill` (live PCR 12..15 quote, X.509 chain,
    1-byte tamper rejection, escrow key revocation, YFW drop rule, SOC alert).
  - Runs `/bin/yamattestd --siem-stream 10.0.2.2 <port>` (streams signed Merkle
    checkpoint + WORM status over TLS to host SIEM collector, asserts SIEM_ACK).
"""
from __future__ import annotations

import os
import shutil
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


def start_siem_server(cert_path: str, key_path: str, received: list[str]):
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
                    data = tls.recv(4096).decode("utf-8", "replace")
                    if data:
                        received.append(data.strip())
                    tls.sendall(b"SIEM_ACK\n")
            except Exception:  # noqa: BLE001
                pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    return port, stop, srv


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[ATTEST] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    swtpm_dir = tempfile.mkdtemp(prefix="yamos_attest_swtpm_")
    swtpm_sock = os.path.join(swtpm_dir, "swtpm.sock")
    swtpm_proc = subprocess.Popen(
        ["swtpm", "socket", "--tpmstate", f"dir={swtpm_dir}",
         "--ctrl", f"type=unixio,path={swtpm_sock}", "--tpm2", "--log", "level=0"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        if os.path.exists(swtpm_sock):
            break
        time.sleep(0.05)

    received: list[str] = []
    siem_port, stop_ev, srv_sock = start_siem_server(
        os.path.join(REPO, "build/net/yamos-server.crt"),
        os.path.join(REPO, "build/net/yamos-server.key"),
        received,
    )

    iso = os.path.join(REPO, "build/yamkernel.iso")
    disk = os.path.join(REPO, "build/yamos-fat32.disk")
    sock = os.path.join(tempfile.gettempdir(), f"yamos_attest_{os.getpid()}.sock")
    log_path = os.path.join(REPO, "build/attestation_probe.log")
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-chardev", f"socket,id=chrtpm,path={swtpm_sock}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
        "-device", "tpm-crb,tpmdev=tpm0",
        "-m", "512M", "-smp", "2", "-display", "none",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    out_drill = out_siem = full_log = ""
    boot_ok = False
    try:
        with SerialVM(qargs, sock, log_path) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                out_drill = vm.run_cmd("run /bin/yamattestd --attest-drill",
                                       wait_marker="[YAMATTESTD] ATTEST_DRILL ", timeout_s=45.0)
                out_siem = vm.run_cmd(f"run /bin/yamattestd --siem-stream 10.0.2.2 {siem_port}",
                                      wait_marker="[YAMATTESTD] SIEM_STREAM ", timeout_s=45.0)
            full_log = strip_ansi(vm.snapshot())
    finally:
        stop_ev.set()
        srv_sock.close()
        swtpm_proc.terminate()
        try:
            swtpm_proc.wait(timeout=5)
        except Exception:
            swtpm_proc.kill()
        shutil.rmtree(swtpm_dir, ignore_errors=True)

    rec("boot_with_swtpm", boot_ok, "booted" if boot_ok else "timeout")
    rec("attest_and_quarantine_drill", "[YAMATTESTD] ATTEST_DRILL PASS" in out_drill,
        next((l.strip() for l in out_drill.splitlines() if "[YAMATTESTD] ATTEST_DRILL" in l), "missing"))
    rec("siem_mtls_stream", "[YAMATTESTD] SIEM_STREAM PASS" in out_siem,
        next((l.strip() for l in out_siem.splitlines() if "[YAMATTESTD] SIEM_STREAM" in l), "missing"))
    rec("siem_received_merkle", bool(received) and "MERKLE_CHECKPOINT" in received[0] and "latest_merkle=" in received[0],
        received[0][:180] if received else "no SIEM payload received")
    bad = [m for m in BAD if m in full_log]
    rec("no_kernel_faults", not bad, "0 faults" if not bad else "found: " + ",".join(bad))

    dt = time.monotonic() - t0
    write_reports("verify-attestation", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[ATTEST] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
