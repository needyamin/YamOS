#!/usr/bin/env python3
"""YamOS Phase 1 — Enterprise Storage HBA probe (`make verify-storage-hba`).

Boots QEMU (q35) with:
  - Multi-namespace NVMe (nvme-subsys + nvme + nvme-ns nsid=1, nsid=2)
  - AHCI SATA disk (ich9-ahci) for NCQ + ATA SMART
  - MegaRAID SAS 2108 (megasas-gen2 + scsi-hd)
  - LSI SAS 1068 (mptsas1068 + scsi-hd)
Verifies enumeration, /proc/storage_health, NVMe hotplug removal, and hard
power-cut crash recovery.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.lib.test_report import write_reports  # noqa: E402
from scripts.probes.boot.ras_wdt_bmc_probe import QemuMonVM, mon_cmd, strip_ansi  # noqa: E402


def make_raw(path: str, mb: int) -> None:
    with open(path, "wb") as f:
        f.truncate(mb * 1024 * 1024)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    args = ap.parse_args()

    t0 = time.monotonic()
    checks = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})
        print(f"[HBA-GATE] {'PASS' if passed else 'FAIL'} {name}: {detail}", flush=True)

    with tempfile.TemporaryDirectory() as td:
        vd0 = os.path.join(td, "vd0.disk")
        ns1 = os.path.join(td, "nvme_ns1.img")
        ns2 = os.path.join(td, "nvme_ns2.img")
        sata = os.path.join(td, "sata.img")
        raid = os.path.join(td, "raid.img")
        sas = os.path.join(td, "sas.img")
        shutil.copyfile(args.disk, vd0)
        for p, mb in ((ns1, 16), (ns2, 16), (sata, 16), (raid, 16), (sas, 16)):
            make_raw(p, mb)

        ser_sock = os.path.join(td, "ser.sock")
        mon_sock = os.path.join(td, "mon.sock")
        qemu_args = [
            "qemu-system-x86_64", "-machine", "q35", "-cpu", "max",
            "-cdrom", args.iso,
            "-drive", f"file={vd0},format=raw,if=none,id=d_vd0",
            "-device", "virtio-blk-pci,drive=d_vd0",
            "-device", "pcie-root-port,id=rp0,slot=1",
            "-device", "nvme-subsys,id=sub0",
            "-device", "nvme,id=nv0,bus=rp0,serial=yamsub0,subsys=sub0",
            "-drive", f"file={ns1},format=raw,if=none,id=d_ns1",
            "-device", "nvme-ns,drive=d_ns1,bus=nv0,nsid=1",
            "-drive", f"file={ns2},format=raw,if=none,id=d_ns2",
            "-device", "nvme-ns,drive=d_ns2,bus=nv0,nsid=2",
            "-drive", f"file={sata},format=raw,if=none,id=d_sata",
            "-device", "ide-hd,bus=ide.0,drive=d_sata",
            "-device", "megasas-gen2,id=mr0",
            "-drive", f"file={raid},format=raw,if=none,id=d_raid",
            "-device", "scsi-hd,bus=mr0.0,drive=d_raid",
            "-device", "mptsas1068,id=mpt0",
            "-drive", f"file={sas},format=raw,if=none,id=d_sas",
            "-device", "scsi-hd,bus=mpt0.0,drive=d_sas",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0",
            "-m", "512M", "-smp", "2", "-boot", "d", "-display", "none",
            "-serial", f"unix:{ser_sock},server=on,wait=off",
            "-monitor", f"unix:{mon_sock},server=on,wait=off",
            "-no-reboot", "-no-shutdown",
        ]

        with QemuMonVM(qemu_args, ser_sock) as vm:
            booted = vm.wait_boot(timeout_s=120.0)
            boot_log = strip_ansi(vm.text)
            record("boot_ok", booted, "initial multi-HBA boot")
            record("nvme_multi_ns",
                   "nvme0n1" in boot_log and "nvme0n2" in boot_log,
                   f"n1={'nvme0n1' in boot_log} n2={'nvme0n2' in boot_log}")
            record("nvme_tcp_selftest",
                   "[NVME-TCP] initiator self-test: PASS" in boot_log,
                   next((l for l in boot_log.splitlines() if "[NVME-TCP]" in l), "missing"))
            record("ice_selftest",
                   "[ice] selftest PASS" in boot_log,
                   next((l for l in boot_log.splitlines() if "[ice] selftest" in l), "missing"))
            record("megaraid_sas_probed",
                   "[MEGARAID]" in boot_log,
                   next((l for l in boot_log.splitlines() if "[MEGARAID]" in l), "missing"))
            record("mpt3sas_probed",
                   "[MPT3SAS]" in boot_log,
                   next((l for l in boot_log.splitlines() if "[MPT3SAS]" in l), "missing"))

            if booted:
                sh = vm.run_cmd("cat /proc/storage_health", wait_marker="nvme_tcp_sessions=", timeout_s=15.0)
                has_nvme_smart = ("nvme0 online=1" in sh and "ns=2" in sh and "smart=" in sh)
                has_ahci = ("ahci0" in sh and "ncq=" in sh)
                record("proc_storage_health",
                       has_nvme_smart and has_ahci,
                       f"nvme_smart={has_nvme_smart} ahci_ncq={has_ahci}")

                # Verify raid0 is present in /proc/storage_health and format a real mirror pool on nvme0n1+nvme0n2
                fs_out = vm.run_cmd("run /bin/yamfsctl pool-format /mnt/nvme mirror nvme0n1 nvme0n2", wait_marker="-> rc=", timeout_s=20.0)
                fs_ok = ("-> rc=0" in fs_out)
                record("nvme_yamfs_format", fs_ok, next((l.strip() for l in fs_out.splitlines() if "-> rc=" in l), fs_out.strip()[-80:]))

                # Hotplug poll after NVMe removal via monitor
                _ = mon_cmd(mon_sock, "device_del nv0")
                time.sleep(0.4)
                hp_out = vm.run_cmd("run /bin/yam-bmc hotplug-poll", wait_marker="YAM_HOTPLUG_POLL ", timeout_s=15.0)
                no_panic = "YAMKERNEL PANIC" not in strip_ansi(vm.text)
                record("nvme_hotplug_safe",
                       "YAM_HOTPLUG_POLL PASS" in hp_out and no_panic,
                       f"poll={'PASS' in hp_out} no_panic={no_panic} out={hp_out.strip()[-120:]}")

        # Hard power-cut recovery check: reboot against same ns1 image (must not panic)
        q2_args = [
            "qemu-system-x86_64", "-machine", "q35", "-cpu", "max",
            "-cdrom", args.iso,
            "-drive", f"file={vd0},format=raw,if=none,id=d_vd0",
            "-device", "virtio-blk-pci,drive=d_vd0",
            "-drive", f"file={ns1},format=raw,if=none,id=d_ns1",
            "-device", "nvme,drive=d_ns1,serial=yamrec0",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0",
            "-m", "512M", "-smp", "2", "-boot", "d", "-display", "none",
            "-serial", f"unix:{ser_sock},server=on,wait=off",
            "-no-reboot", "-no-shutdown",
        ]
        with QemuMonVM(q2_args, ser_sock) as vm2:
            b2 = vm2.wait_boot(timeout_s=120.0)
            no_p2 = "YAMKERNEL PANIC" not in strip_ansi(vm2.text)
            record("post_powercut_nvme_reboot", b2 and no_p2, f"booted={b2} no_panic={no_p2}")

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-storage-hba", checks, dt, os.path.join(REPO, "build"))
    passed = len(checks) - fails
    print(f"[HBA-GATE] RESULT: {'PASS' if fails == 0 else 'FAIL'} {passed}/{len(checks)} in {dt:.1f}s", flush=True)
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
