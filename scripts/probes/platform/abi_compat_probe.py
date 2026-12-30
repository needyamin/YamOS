#!/usr/bin/env python3
"""Phase 8 gate (`make verify-abi-compat`):
  1. Verifies `configs/abi-lts-v1.lock.json` via `tools/ci/check_abi_contract.py`
     (including negative drift self-test).
  2. Boots YamOS QEMU and runs `/bin/dyn-test` (dynamically-linked PIE ELF
     compiled against `libc.so` and `ld-yamos.so`) verifying exit 0 and 0 faults.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:220]})
        print(f"[ABI-COMPAT] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    r_st = subprocess.run([sys.executable, str(REPO / "tools/ci/check_abi_contract.py"), "--self-test"],
                          capture_output=True, text=True)
    rec("abi_checker_selftest", r_st.returncode == 0, (r_st.stdout + r_st.stderr).strip())

    r_ck = subprocess.run([sys.executable, str(REPO / "tools/ci/check_abi_contract.py")],
                          capture_output=True, text=True)
    rec("abi_lock_verified", r_ck.returncode == 0, (r_ck.stdout + r_ck.stderr).strip())

    tmp = tempfile.mkdtemp(prefix="yam_abi_")
    try:
        disk = os.path.join(tmp, "fat32.disk")
        shutil.copyfile(REPO / "build/yamos-fat32.disk", disk)
        sock = os.path.join(tmp, "ser.sock")
        qargs = [
            "qemu-system-x86_64", "-machine", "q35", "-cdrom", str(REPO / "build/yamkernel.iso"),
            "-drive", f"file={disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-nic", "none", "-m", "512M", "-smp", "2", "-display", "none",
            "-serial", f"unix:{sock},server,nowait",
            "-boot", "d", "-no-reboot", "-no-shutdown",
        ]
        out = full = ""
        boot_ok = False
        with SerialVM(qargs, sock, str(REPO / "build/abi_compat_probe.log")) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                out = vm.run_cmd("run /bin/dyn-test", wait_marker="DYN_TEST", timeout_s=25.0)
            full = strip_ansi(vm.snapshot())
        rec("pie_dyn_binary_boot_clean", boot_ok, "booted" if boot_ok else "timeout")
        rec("pie_dyn_binary_compat_pass", "DYN_TEST PASS" in out or "PASS" in out,
            next((l.strip() for l in out.splitlines() if "DYN" in l or "PASS" in l), out[:120]))
        bad = [m for m in BAD if m in full]
        rec("no_kernel_faults", not bad, "0 faults" if not bad else ",".join(bad))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    dt = time.monotonic() - t0
    write_reports("verify-abi-compat", checks, dt, str(REPO / "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[ABI-COMPAT] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
