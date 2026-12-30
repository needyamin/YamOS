#!/usr/bin/env python3
"""Phase 4 gate (`make verify-pqc-hsm`):
  1. Host ASan+UBSan PQC & RFC 8452 AES-256-GCM-SIV test (0 hits).
  2. Build host `pqc_sign_tool` + run 3-of-5 HSM quorum ceremony (`--verify-ceremony`).
  3. Boot YamOS ISO, run `/bin/yamattestd --pqc-hsm-selftest`,
     `/bin/tls-worker --pqc-selftest`, `/bin/mtls-admin --pqc-selftest`.
  4. Verify `/proc/sec_hardening` (`rwx_kernel=0 rwx_user=0`), `/proc/mac_policy`,
     `/proc/audit_merkle`, and zero kernel faults.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]")


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[PQC-HSM] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    # 1. Host ASan+UBSan crypto test
    os.makedirs(os.path.join(REPO, "build/host"), exist_ok=True)
    host_bin = os.path.join(REPO, "build/host/pqc_crypto_host_test")
    subprocess.check_call([
        "gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
        "-Isrc", "-Isrc/include", "-Ithird_party/mbedtls/include",
        "scripts/host/pqc_crypto_host_test.c",
        "src/crypto/pqc_fips202.c", "src/crypto/ml_kem768.c", "src/crypto/ml_dsa65.c",
        "src/crypto/aes_gcm_siv.c", "src/crypto/x25519.c", "src/crypto/ed25519.c",
        "third_party/mbedtls/library/libmbedcrypto.a",
        "-o", host_bin,
    ], cwd=REPO)
    env = dict(os.environ, UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    r1 = subprocess.run([host_bin], cwd=REPO, env=env, capture_output=True, text=True, check=False)
    rec("host_pqc_asan_ubsan", r1.returncode == 0 and "[HOST-PQC] PASS" in r1.stdout,
        (r1.stdout + r1.stderr).strip().splitlines()[-1] if (r1.stdout + r1.stderr).strip() else f"rc={r1.returncode}")

    # 2. Build pqc_sign_tool & run 3-of-5 HSM quorum ceremony
    sign_tool = os.path.join(REPO, "build/host/pqc_sign_tool")
    subprocess.check_call([
        "gcc", "-O2", "-Wall", "-Wextra", "-Werror",
        "-Isrc", "-Isrc/include", "-Ithird_party/mbedtls/include",
        "scripts/host/pqc_sign_tool.c",
        "src/crypto/pqc_fips202.c", "src/crypto/ml_dsa65.c", "src/crypto/ed25519.c",
        "third_party/mbedtls/library/libmbedcrypto.a",
        "-o", sign_tool,
    ], cwd=REPO)
    rq = subprocess.run(
        ["python3", "scripts/signing/hsm_quorum_ceremony.py", "--verify-ceremony"],
        cwd=REPO, capture_output=True, text=True, check=False,
    )
    rec("quorum_3of5_dual_sign", rq.returncode == 0 and "[QUORUM] PASS" in rq.stdout,
        rq.stdout.strip() or rq.stderr.strip())

    # 3. Boot YamOS in QEMU & verify in-guest PQC/HSM/MAC/hardening/audit
    iso = os.path.join(REPO, "build/yamkernel.iso")
    disk = os.path.join(REPO, "build/yamos-fat32.disk")
    sock = os.path.join(tempfile.gettempdir(), f"yamos_pqchsm_{os.getpid()}.sock")
    log_path = os.path.join(REPO, "build/pqc_hsm_probe.log")
    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-m", "512M", "-smp", "2", "-display", "none",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    out_att = out_tls = out_mtls = out_proc = full_log = ""
    boot_ok = False
    with SerialVM(qargs, sock, log_path) as vm:
        boot_ok = vm.wait_boot(150.0)
        if boot_ok:
            out_att = vm.run_cmd("run /bin/yamattestd --pqc-hsm-selftest",
                                 wait_marker="[YAMATTESTD] PQC_HSM ", timeout_s=60.0)
            out_tls = vm.run_cmd("run /bin/tls-worker --pqc-selftest",
                                 wait_marker="[TLS-WORKER] PQC ", timeout_s=45.0)
            out_mtls = vm.run_cmd("run /bin/mtls-admin --pqc-selftest",
                                  wait_marker="[MTLS-ADMIN] PQC ", timeout_s=45.0)
            out_proc = vm.run_cmd("cat /proc/sec_hardening", wait_marker="rwx_kernel=", timeout_s=20.0)
            out_proc += "\n" + vm.run_cmd("cat /proc/mac_policy", wait_marker="mode=", timeout_s=15.0)
            out_proc += "\n" + vm.run_cmd("cat /proc/audit_merkle", wait_marker="latest_merkle=", timeout_s=15.0)
        full_log = strip_ansi(vm.snapshot())

    rec("boot_clean", boot_ok, "booted" if boot_ok else "timeout")
    rec("yamattestd_pqc_hsm", "[YAMATTESTD] PQC_HSM PASS" in out_att,
        next((l.strip() for l in out_att.splitlines() if "[YAMATTESTD] PQC_HSM" in l), "missing"))
    rec("tls_worker_pqc", "[TLS-WORKER] PQC PASS" in out_tls,
        next((l.strip() for l in out_tls.splitlines() if "[TLS-WORKER] PQC" in l), "missing"))
    rec("mtls_admin_pqc", "[MTLS-ADMIN] PQC PASS" in out_mtls,
        next((l.strip() for l in out_mtls.splitlines() if "[MTLS-ADMIN] PQC" in l), "missing"))
    rwx_ok = bool(re.search(r"rwx_kernel=0\s+rwx_user=0", out_proc))
    rec("zero_rwx_hardening", rwx_ok and "mode=enforcing" in out_proc and "latest_merkle=" in out_proc,
        " | ".join(l.strip() for l in out_proc.splitlines() if any(k in l for k in ("rwx_kernel=", "mode=", "latest_merkle=")))[:200])
    bad = [m for m in BAD if m in full_log]
    rec("no_kernel_faults", not bad, "0 faults" if not bad else "found: " + ",".join(bad))

    dt = time.monotonic() - t0
    write_reports("verify-pqc-hsm", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[PQC-HSM] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
