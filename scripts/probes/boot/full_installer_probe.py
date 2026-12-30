#!/usr/bin/env python3
"""
YamOS Full-Face Interactive Installer Verification Probe.

Validates the upgraded `/bin/yaminstall` features end to end:
  1. Static boot menu checks (`limine.conf` keeps `/YamKernel` default first
     and exposes `/Install YamOS (Interactive Installer)` with `yamos.installer=1`).
  2. Hardware discovery (`--sysinfo` and `--list-disks`, confirming RAM disk
     `zram0` is excluded from install targets).
  3. Unattended `--answer` install with real GPT swap (`swap_mib=64`),
     `zram_mib=128`, `memory_profile=server`, `timezone=Asia/Dhaka`,
     `ssh_enabled=yes`, `cloud_init=nocloud` — then BIOS boot confirming
     swap activation, memory config application, persisted config files, and
     presence of `tls-worker.elf` and `yamntpd.elf`.
  4. Full 8-step interactive `--full` TUI driven over serial console on a
     512 MiB disk (auto `esp_mib=160` + `swap_mib=128` + extended tools copy,
     `zram=128`, `memory_profile=server`, `hostname=full-node`,
     `timezone=Asia/Dhaka`, save `/tmp/answer.conf`, live progress bar,
     `[S]` drop to shell) — then BIOS boot verifying the installed disk!

Writes `build/report-verify-full-installer.json` / `.xml`.
"""
import argparse
import json
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.boot.installer_probe import (  # noqa: E402
    make_blank_disk,
    make_fat_disk,
    qemu_args_iso,
    qemu_args_installed,
    send_keys,
    wait_boot_installed,
    wait_new,
)
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def run(args) -> int:
    t0 = time.monotonic()
    checks = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    # 1. Static limine.conf check
    limine_txt = open(os.path.join(REPO, "limine.conf"), encoding="utf-8").read()
    idx_main = limine_txt.find("/YamKernel")
    idx_inst = limine_txt.find("/Install YamOS (Interactive Installer)")
    record(
        "limine_installer_entry",
        idx_main >= 0 and idx_inst > idx_main and "cmdline: yamos.installer=1" in limine_txt[idx_inst:],
        f"main_pos={idx_main} inst_pos={idx_inst}",
    )

    bdir = os.path.join(REPO, "build")
    os.makedirs(bdir, exist_ok=True)
    disk_ans = os.path.join(bdir, "full_inst_ans.disk")
    disk_full = os.path.join(bdir, "full_inst_tui.disk")
    ans_media = os.path.join(bdir, "full_inst_cfg.disk")
    for p in (disk_ans, disk_full, ans_media):
        if os.path.exists(p):
            os.unlink(p)

    answer_text = (
        "disk=vd0\n"
        "hostname=full-ans\n"
        "admin_user=admin\n"
        "admin_password=FullAns-Pass-2026\n"
        "network=dhcp\n"
        "profiles=base,ops\n"
        "encrypt=no\n"
        "esp_mib=96\n"
        "swap_mib=64\n"
        "zram_mib=128\n"
        "memory_profile=server\n"
        "timezone=Asia/Dhaka\n"
        "ssh_enabled=yes\n"
        "cloud_init=nocloud\n"
    )

    # 2. --sysinfo, --list-disks, and --answer install with swap/zram/tz/cloud-init
    make_blank_disk(disk_ans, 320)
    make_fat_disk(ans_media, {"full.conf": answer_text})
    sock = f"/tmp/yamos_finst_a_{os.getpid()}.sock"
    log_a = os.path.join(bdir, "full_installer_answer.log")
    sysinfo_out = ""
    disks_out = ""
    inst_out = ""
    boot_a = False
    with SerialVM(qemu_args_iso(args.iso, disk_ans, ans_media, sock), sock, log_a) as q:
        boot_a = q.wait_boot(120.0)
        if boot_a:
            sysinfo_out = q.run_cmd("/bin/yaminstall --sysinfo", wait_marker="SYSINFO ", timeout_s=30.0)
            disks_out = q.run_cmd("/bin/yaminstall --list-disks", wait_marker="DISK name=vd0", timeout_s=30.0)
            inst_out = q.run_cmd("/bin/yaminstall --answer /mnt/vd1/full.conf", wait_marker="INSTALL PASS", timeout_s=420.0)

    record(
        "sysinfo_reports_hardware",
        boot_a and "SYSINFO " in sysinfo_out and "cpus=2" in sysinfo_out and "firmware=bios" in sysinfo_out and "ram_total_mib=" in sysinfo_out,
        next((l.strip() for l in sysinfo_out.splitlines() if "SYSINFO " in l), sysinfo_out[-160:]),
    )
    record(
        "list_disks_excludes_zram",
        boot_a and "DISK name=vd0" in disks_out and "zram0" not in disks_out,
        next((l.strip() for l in disks_out.splitlines() if "DISK " in l), disks_out[-160:]),
    )
    record(
        "answer_install_with_swap_pass",
        "INSTALL PASS" in inst_out and "swap_mib=64" in inst_out and "hostname=full-ans" in inst_out,
        next((l.strip() for l in inst_out.splitlines() if "INSTALL PASS" in l), inst_out[-160:]),
    )

    # 3. Boot installed disk and verify GPT swap, memory.conf, timezone, cloud-init, tools
    sock = f"/tmp/yamos_finst_b_{os.getpid()}.sock"
    log_b = os.path.join(bdir, "full_installer_boot_ans.log")
    boot_b = False
    b_full = ""
    mem_conf = ""
    tz_conf = ""
    ci_conf = ""
    inst_conf = ""
    esp_ls = ""
    with SerialVM(qemu_args_installed(disk_ans, sock, uefi=False), sock, log_b) as q:
        boot_b, b_full = wait_boot_installed(q, 120.0)
        if boot_b:
            mem_conf = q.run_cmd("cat /etc/yamos/memory.conf", wait_marker="swappiness=", timeout_s=20.0)
            tz_conf = q.run_cmd("cat /etc/yamos/timezone", wait_marker="offset_min=", timeout_s=20.0)
            ci_conf = q.run_cmd("cat /etc/yamos/cloud-init.conf", wait_marker="mode=", timeout_s=20.0)
            inst_conf = q.run_cmd("cat /etc/yamos/install.conf", wait_marker="boot_uefi=", timeout_s=20.0)
            esp_ls = q.run_cmd("ls /boot/efi/boot", wait_marker="modules.manifest", timeout_s=20.0)

    record(
        "installed_gpt_swap_enabled",
        boot_b and "Enabled GPT swap partition" in b_full,
        next((l.strip() for l in b_full.splitlines() if "GPT swap" in l), "missing GPT swap log"),
    )
    record(
        "installed_memory_tuning_applied",
        boot_b and "memory: profile=server zram=128MiB disk_swap=on" in b_full
        and "memory_profile=server" in mem_conf and "zram_mib=128" in mem_conf and "swappiness=30" in mem_conf,
        next((l.strip() for l in b_full.splitlines() if "memory: profile=" in l), mem_conf[:120]),
    )
    record(
        "installed_timezone_and_cloud_init",
        "timezone=Asia/Dhaka" in tz_conf and "offset_min=360" in tz_conf and "mode=nocloud" in ci_conf,
        f"tz={len(tz_conf)}b ci={len(ci_conf)}b",
    )
    record(
        "installed_conf_not_truncated",
        all(k in inst_conf for k in ("swap_mib=64", "zram_mib=128", "memory_profile=server",
                                     "timezone=Asia/Dhaka", "ssh_enabled=yes", "cloud_init=nocloud",
                                     "boot_bios=limine", "boot_uefi=limine")),
        f"bytes={len(inst_conf)}",
    )
    record(
        "installed_base_runtime_tools",
        "tls-worker.elf" in esp_ls and "yamntpd.elf" in esp_ls,
        "tls-worker.elf and yamntpd.elf on ESP",
    )

    # 4. Interactive 8-step --full TUI on a 512 MiB disk (auto ESP=160, Swap=128)
    make_blank_disk(disk_full, 512)
    sock = f"/tmp/yamos_finst_c_{os.getpid()}.sock"
    log_c = os.path.join(bdir, "full_installer_tui.log")
    tui_boot = False
    tui_done = ""
    tui_saved_ans = ""
    with SerialVM(qemu_args_iso(args.iso, disk_full, None, sock), sock, log_c) as q:
        tui_boot = q.wait_boot(120.0)
        if tui_boot:
            since = len(q.snapshot())
            q.sock.sendall(b"/bin/yaminstall --full\r")
            wait_new(q, "Step 1/8 - System", 30.0, since)
            # Step 1 System -> Enter (Continue)
            send_keys(q, "\r")
            wait_new(q, "Step 2/8 - Storage", 10.0, since)
            # Step 2 Storage: Down x6 -> Encrypt -> Space (off) -> Down x3 -> Continue -> Enter
            send_keys(q, "\x1b[B" * 6 + " " + "\x1b[B" * 3 + "\r")
            wait_new(q, "Step 3/8 - Memory", 10.0, since)
            # Step 3 Memory: ZRAM auto->0->64->128 (Right x3), Down x2 -> MemProf -> server (Right x2), Down -> Continue
            send_keys(q, "\x1b[C" * 3 + "\x1b[B" * 2 + "\x1b[C" * 2 + "\x1b[B\r")
            wait_new(q, "Step 4/8 - Network", 10.0, since)
            # Step 4 Network: Hostname yamos -> full-node, Down x5 -> Continue -> Enter
            send_keys(q, "\x7f" * 5 + "full-node" + "\x1b[B" * 5 + "\r")
            wait_new(q, "Step 5/8 - Region, Admin & SSH", 10.0, since)
            # Step 5 Access: TZ -> Asia/Dhaka (Right x5), Down x2 -> Pass, Down -> Pass2, Down x4 -> Continue
            send_keys(q, "\x1b[C" * 5 + "\x1b[B" * 2)
            send_keys(q, "FullPass-2026")
            send_keys(q, "\x1b[B")
            send_keys(q, "FullPass-2026")
            send_keys(q, "\x1b[B" * 4 + "\r")
            wait_new(q, "Step 6/8 - Services", 10.0, since)
            # Step 6 Services: Down x6 -> Continue -> Enter
            send_keys(q, "\x1b[B" * 6 + "\r")
            wait_new(q, "Step 7/8 - Review", 10.0, since)
            # Step 7 Review: Down -> Save Answer File -> Enter, Up -> Install Now -> Enter
            send_keys(q, "\x1b[B\r")
            wait_new(q, "Saved /tmp/answer.conf", 10.0, since)
            send_keys(q, "\x1b[A\r")
            tui_done = wait_new(q, "installation completed successfully!", 420.0, since)
            wait_new(q, "Drop to shell", 15.0, since)
            q.sock.sendall(b"s")
            time.sleep(1.0)
            tui_saved_ans = q.run_cmd("cat /tmp/answer.conf", wait_marker="cloud_init=", timeout_s=20.0)

    record(
        "full_tui_completes_install",
        tui_boot and "installation completed successfully!" in tui_done,
        "8-step --full TUI installed to 512 MiB disk",
    )
    record(
        "full_tui_saves_answer_file",
        "hostname=full-node" in tui_saved_ans and "swap_mib=128" in tui_saved_ans
        and "esp_mib=160" in tui_saved_ans and "zram_mib=128" in tui_saved_ans
        and "memory_profile=server" in tui_saved_ans and "timezone=Asia/Dhaka" in tui_saved_ans,
        f"answer_bytes={len(tui_saved_ans)}",
    )

    # 5. Boot the 512 MiB --full installed disk and confirm extended tools + settings
    sock = f"/tmp/yamos_finst_d_{os.getpid()}.sock"
    log_d = os.path.join(bdir, "full_installer_boot_tui.log")
    boot_d = False
    d_full = ""
    d_esp = ""
    with SerialVM(qemu_args_installed(disk_full, sock, uefi=False), sock, log_d) as q:
        boot_d, d_full = wait_boot_installed(q, 120.0)
        if boot_d:
            d_esp = q.run_cmd("ls /boot/efi/boot", wait_marker="modules.manifest", timeout_s=20.0)

    record(
        "full_tui_disk_boots_with_tools",
        boot_d and "full-node" in d_full and "memory: profile=server zram=128MiB disk_swap=on" in d_full
        and "yamgit.elf" in d_esp and "yfw.elf" in d_esp,
        f"boot={boot_d} yamgit={'yamgit.elf' in d_esp} yfw={'yfw.elf' in d_esp}",
    )

    for p in (disk_ans, disk_full, ans_media):
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-full-installer", checks, dt, bdir)
    for c in checks:
        print(f"[FULL-INSTALLER] {'PASS' if c['passed'] else 'FAIL'} {c['name']}: {c['detail']}", flush=True)
    total = len(checks)
    if fails == 0:
        print(f"[FULL-INSTALLER] RESULT: PASS {total}/{total} checks in {dt:.1f}s", flush=True)
        return 0
    print(f"[FULL-INSTALLER] RESULT: FAIL {total - fails}/{total} checks in {dt:.1f}s", flush=True)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS full-face installer verification probe")
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    args = ap.parse_args()
    if not os.path.exists(args.iso):
        print(f"[FULL-INSTALLER] missing ISO: {args.iso}", file=sys.stderr)
        return 1
    for tool in ("qemu-system-x86_64", "mformat", "mcopy"):
        if not shutil.which(tool):
            print(f"[FULL-INSTALLER] missing tool: {tool}", file=sys.stderr)
            return 1
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
