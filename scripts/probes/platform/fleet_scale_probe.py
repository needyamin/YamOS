#!/usr/bin/env python3
"""Phase 6 gate (`make verify-fleet-scale`):
  - Boots YamOS QEMU and runs `/bin/yamfleetd --scale-drill --nodes 1024 --relays 4`.
  - Verifies: 1,024 nodes behind 4 regional pull-through relays, real mTLS relay
    heartbeat, backbone-outage survival, signed YAMGITOPS1 drift auto-remediation,
    and real kernel A/B OTA canary failure halting rollout and reverting cleanly
    before promoting the fixed release across all 5 rings.
"""
from __future__ import annotations

import os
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
        print(f"[FLEET] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    iso = os.path.join(REPO, "build/yamkernel.iso")
    disk = os.path.join(REPO, "build/yamos-fat32.disk")
    sock = os.path.join(tempfile.gettempdir(), f"yamos_fleet_{os.getpid()}.sock")
    log_path = os.path.join(REPO, "build/fleet_scale_probe.log")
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
    with SerialVM(qargs, sock, log_path) as vm:
        boot_ok = vm.wait_boot(150.0)
        if boot_ok:
            out = vm.run_cmd("run /bin/yamfleetd --scale-drill --nodes 1024 --relays 4",
                             wait_marker="[YAMFLEETD] SCALE_DRILL ", timeout_s=60.0)
        full_log = strip_ansi(vm.snapshot())

    line = next((l.strip() for l in out.splitlines() if "[YAMFLEETD] SCALE_DRILL" in l), "missing")
    rec("boot_clean", boot_ok, "booted" if boot_ok else "timeout")
    rec("scale_1024_mtls_relays",
        "[YAMFLEETD] SCALE_DRILL PASS" in line and "nodes=1024" in line and "relays=4" in line and "mtls=1" in line,
        line)
    rec("gitops_backbone_drift_remediate",
        "backbone_survive=1" in line and "gitops_sig=1" in line and "drift_fixed=1024" in line,
        line)
    rec("ab_canary_halt_and_rollback",
        "canary_halt=1" in line and "canary_rollback=1" in line and "prod_untouched=1020" in line and "rings_promoted=5" in line,
        line)
    bad = [m for m in BAD if m in full_log]
    rec("no_kernel_faults", not bad, "0 faults" if not bad else "found: " + ",".join(bad))

    dt = time.monotonic() - t0
    write_reports("verify-fleet-scale", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[FLEET] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
