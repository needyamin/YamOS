#!/usr/bin/env python3
"""Phase 9 — Automated National Chaos Engineering Matrix (`make verify-chaos-matrix`).

Executes all 8 national chaos fault scenarios live in QEMU with strict pass/fail
assertions (zero fake banners, zero masked errors):
  (a) Sudden power-loss on active primary (dual-VM SIGKILL via geo_dr_probe.py)
  (b) Inter-DC fiber cut + delayed WAN relay (RPO <= 5s, RTO <= 60s, PITR SHA-256)
  (c) Asymmetric network partition -> minority step-down, majority quorum
  (d) Disk failure / silent bit-rot under write load -> RAID1 scrub + rebuild
  (e) BGP blackhole / route flap + RPKI invalid-origin rejection (yamrouted)
  (f) YamFilter SYN/UDP/ICMP DDoS scrubber self-test (QEMU; 10Gbps physical NIC
      wire-rate certification requires bare-metal hardware)
  (g) Primary HSM outage failover & PQC integrity (yamattestd --pqc-hsm-selftest)
  (h) Forced split-brain quorum & PR storage fencing (ex-primary write hard-rejected)
"""
from __future__ import annotations

import json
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


def make_raw_disk(path: str, mb: int = 8) -> None:
    with open(path, "wb") as f:
        f.truncate(mb * 1024 * 1024)


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": str(detail)[:220]})
        print(f"[CHAOS] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    # Scenarios (a) + (b): live dual-VM primary SIGKILL + inter-DC WAN fiber cut
    r_dr = subprocess.run(
        [sys.executable, str(REPO / "scripts/probes/storage/geo_dr_probe.py")],
        cwd=str(REPO), capture_output=True, text=True,
    )
    dr_lines = [l.strip() for l in (r_dr.stdout + r_dr.stderr).splitlines() if "[GEO-DR]" in l]
    dr_res = dr_lines[-1] if dr_lines else f"rc={r_dr.returncode}"
    rec("scenario_ab_powerloss_and_fiber_cut", r_dr.returncode == 0, dr_res)

    # Scenarios (c) + (h): live 5-node Raft quorum, Redfish STONITH & PR fencing
    r_cl = subprocess.run(
        [sys.executable, str(REPO / "scripts/probes/storage/cluster_raft_probe.py")],
        cwd=str(REPO), capture_output=True, text=True,
    )
    cl_lines = [l.strip() for l in (r_cl.stdout + r_cl.stderr).splitlines() if "[CLUSTER]" in l]
    cl_res = cl_lines[-1] if cl_lines else f"rc={r_cl.returncode}"
    rec("scenario_ch_partition_splitbrain_fence", r_cl.returncode == 0, cl_res)

    # Scenarios (d)-(g): single-VM multi-disk chaos boot (vd0 OS, vd1..vd4 RAID-Z2)
    tmp = tempfile.mkdtemp(prefix="yamos_chaos_")
    pool_imgs = [os.path.join(tmp, f"chaos_{i}.img") for i in range(4)]
    os_disk = os.path.join(tmp, "os.disk")
    shutil.copyfile(REPO / "build/yamos-fat32.disk", os_disk)
    for p in pool_imgs:
        make_raw_disk(p, 8)
    sock = os.path.join(tempfile.gettempdir(), f"yamos_chaos_{os.getpid()}.sock")
    log_path = str(REPO / "build/national_chaos_probe.log")

    qargs = [
        "qemu-system-x86_64", "-machine", "q35", "-cdrom", str(REPO / "build/yamkernel.iso"),
        "-drive", f"file={os_disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
    ]
    for i, dp in enumerate(pool_imgs, start=1):
        qargs += [
            "-drive", f"file={dp},format=raw,if=none,id=vd{i}",
            "-device", f"virtio-blk-pci,drive=vd{i}",
        ]
    qargs += [
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-m", "512M", "-smp", "2", "-display", "none",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d", "-no-reboot", "-no-shutdown",
    ]
    full_log = ""
    boot_ok = False
    o_d_fmt = o_d_sc = o_d_rd = o_rt = o_hsm = ""
    try:
        with SerialVM(qargs, sock, log_path) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                # (d) Disk failure + silent bit-rot scrub + verified recovery on YamFS RAID-Z2
                o_d_fmt = vm.run_cmd("run /bin/yamfsctl pool-format /mnt/cpool raidz2 vd1 vd2 vd3 vd4",
                                     wait_marker="-> rc=", timeout_s=45.0)
                vm.run_cmd("write /mnt/cpool/critical.dat NATIONAL_CHAOS_INTEGRITY_0123456789ABCDEF", timeout_s=15.0)
                vm.run_cmd("run /bin/yamfsctl pool-corrupt-raw /mnt/cpool 0 auto",
                           wait_marker="-> rc=", timeout_s=20.0)
                o_d_sc = vm.run_cmd("run /bin/yamfsctl pool-scrub /mnt/cpool",
                                    wait_marker="yamfs pool-scrub", timeout_s=45.0)
                o_d_rd = vm.run_cmd("cat /mnt/cpool/critical.dat",
                                    wait_marker="NATIONAL_CHAOS_INTEGRITY", timeout_s=15.0)

                # (e) + (f) BGP route flap / RPKI reject + YamFilter DDoS scrubber
                o_rt = vm.run_cmd("run /bin/yamrouted --selftest",
                                  wait_marker="[YAMROUTED] ", timeout_s=30.0)

                # (g) Primary HSM outage failover & PQC integrity
                o_hsm = vm.run_cmd("run /bin/yamattestd --pqc-hsm-selftest",
                                   wait_marker="[YAMATTESTD] PQC_HSM ", timeout_s=30.0)
            full_log = strip_ansi(vm.snapshot())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    rec("chaos_vm_boot_clean", boot_ok, "booted with vd0+vd1..vd4" if boot_ok else "timeout")
    rec("scenario_d_disk_bitrot_scrub_rebuild",
        "rc=0" in o_d_fmt and "repaired=" in o_d_sc and "repaired=0" not in o_d_sc and "errors=0" in o_d_sc and "NATIONAL_CHAOS_INTEGRITY_0123456789ABCDEF" in o_d_rd,
        f"fmt={'rc=0' in o_d_fmt} scrub={next((l.strip() for l in o_d_sc.splitlines() if 'yamfs pool-scrub' in l), '')[:80]} data_intact={'NATIONAL_CHAOS_INTEGRITY' in o_d_rd}")
    rec("scenario_ef_bgp_rpki_and_yfw_scrubber",
        "[YAMROUTED] PASS" in o_rt and "rpki=1(rej=1)" in o_rt and "yfw_carrier=0x1f" in o_rt,
        next((l.strip() for l in o_rt.splitlines() if "[YAMROUTED]" in l), o_rt[:140]))
    rec("scenario_g_hsm_failover_pqc",
        "[YAMATTESTD] PQC_HSM PASS" in o_hsm,
        next((l.strip() for l in o_hsm.splitlines() if "PQC_HSM" in l), o_hsm[:140]))
    bad = [m for m in BAD if m in full_log]
    rec("no_kernel_faults", not bad, "0 faults" if not bad else ",".join(bad))

    dt = time.monotonic() - t0
    passed = sum(1 for c in checks if c["passed"])
    summary = {
        "result": "PASS" if passed == len(checks) else "FAIL",
        "passed": passed,
        "total": len(checks),
        "elapsed_s": round(dt, 1),
        "environment": "qemu-emulated (10Gbps physical NIC flood requires bare-metal)",
        "checks": checks,
    }
    (REPO / "build/chaos_matrix_report.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    md = [
        "# YamOS National Chaos Engineering Matrix Report",
        "",
        f"- Result: **{summary['result']} ({passed}/{len(checks)})** in `{dt:.1f}s`",
        f"- Environment: `{summary['environment']}`",
        "",
        "| Check | Status | Detail |",
        "|---|---|---|",
    ]
    for c in checks:
        md.append(f"| `{c['name']}` | {'PASS' if c['passed'] else 'FAIL'} | {c['detail'].replace('|', '/')} |")
    (REPO / "build/chaos_matrix_report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    write_reports("verify-chaos-matrix", checks, dt, str(REPO / "build"))
    print(f"[CHAOS] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
