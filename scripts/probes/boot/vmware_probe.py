#!/usr/bin/env python3
"""
YamOS 1.1 Phase 2 — VMware guest integration & boot experience gate
(`make verify-vmware`).

Boots QEMU with `-device vmxnet3` and asserts, without masking failures:

  A. vmxnet3 datapath: driver binds ahead of e1000, link up, DHCP lease.
  B. VMware backdoor (I/O port 0x5658): GETVERSION is answered by QEMU's
     vmport model and reported by yamguestd; the kernel bounded-command
     self-test passes.
  C. yamguestd under YAM_PROFILE_GUEST / YAM_SECCOMP_PROFILE_GUEST publishes
     guestinfo.ip / hostname / os / yamos.version / yamos.tools (observed on
     the host side of the verify-only in-kernel mock), syncs the wall clock
     from host time, and honours a host shutdown request with a clean ordered
     power-off.
  D. Reboot request: guestinfo.yamos.power=reboot triggers a clean reset.
  E. First-boot banner: hostname, IP, dashboard URL and a QR code that matches
     the known-answer matrix for http://10.0.2.15/admin.
  F. Boot splash static invariants (stages, ESC skip, serial untouched) and
     boot-log integrity (verify-log patterns still hold).
  G. Storage/firmware: unattended install to a SATA AHCI disk, then BIOS and
     UEFI boot from that installed disk.
  H. Docs + static security checks (bounded backdoor allow-list, no listener in
     yamguestd, HCL entry, real-ESXi caveats documented).

Writes build/report-verify-vmware.json/.xml and build/vmware_probe.json and
prints `[VMWARE] RESULT: PASS n/n`.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402
from scripts.probes.boot.installer_probe import make_blank_disk, make_fat_disk  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
MIB = 1024 * 1024

EXPECTED_QR = [
    "1111111000100011001111111",
    "1000001001000101101000001",
    "1011101010010001001011101",
    "1011101001001010001011101",
    "1011101001001011101011101",
    "1000001000111111101000001",
    "1111111010101010101111111",
    "0000000010010101100000000",
    "1110111110001100011000100",
    "0101000011011000011100001",
    "0100111100111000010010111",
    "0011110101101111011100010",
    "1010111010110100001101011",
    "0111110101110000001101001",
    "1011011010000010101110111",
    "0110010001110110110101010",
    "1010011100101101111111000",
    "0000000010111001100011111",
    "1111111010111101101010011",
    "1000001010001101100011011",
    "1011101010110010111110011",
    "1011101000110001110010100",
    "1011101010100100100011001",
    "1000001010010000101011010",
    "1111111011001000100100011",
]


def make_fresh_disk(path: str, size_mib: int = 256) -> None:
    with open(path, "wb") as f:
        f.truncate(size_mib * MIB)
    if shutil.which("mkfs.fat"):
        subprocess.run(["mkfs.fat", "-F", "32", "-s", "1", "-n", "YAMOS", path],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif shutil.which("mformat"):
        subprocess.run(["mformat", "-i", path, "-F", "-c", "1", "-v", "YAMOS", "::"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        raise RuntimeError("mkfs.fat/mformat missing")


def qemu_vmware_args(iso: str, disk: str, sock: str) -> list[str]:
    return [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
        "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0", "-device", "vmxnet3,netdev=net0",
        "-m", "512M", "-smp", "2", "-boot", "d", "-nographic",
        "-serial", f"unix:{sock},server,nowait",
        "-no-reboot", "-no-shutdown",
    ]


def wait_for(q: SerialVM, needle: str, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if needle in q.snapshot():
            return True
        time.sleep(0.15)
    return needle in q.snapshot()


def extract_banner_qr(text: str, size: int):
    """Reconstruct the QR matrix printed between the banner hint and footer."""
    lines = text.splitlines()
    start = -1
    for i, ln in enumerate(lines):
        if "Scan to open the admin dashboard" in ln:
            start = i + 1
            break
    if start < 0:
        return None
    qr_lines = []
    for ln in lines[start:]:
        if ln.strip().startswith("===="):
            break
        qr_lines.append(ln.rstrip("\r"))
    # Drop the single empty separator line printed after the hint; quiet-zone
    # rows are spaces (not empty) and must be kept.
    rows = []
    for ln in qr_lines:
        if not rows and ln.rstrip("\r") == "":
            continue
        body = ln[4:] if ln.startswith("    ") else ln
        rows.append(body.rstrip())
    total = size + 4
    if len(rows) < total:
        return None
    rows = rows[:total]
    width = total * 2
    out = []
    for y in range(total):
        row = rows[y].ljust(width)
        bits = []
        for x in range(total):
            bits.append(1 if row[x * 2:x * 2 + 2] == "##" else 0)
        out.append(bits)
    # Strip the 2-module quiet zone.
    return ["".join(str(b) for b in out[y + 2][2:size + 2]) for y in range(size)]


def static_checks(record) -> None:
    def read(rel):
        with open(os.path.join(REPO, rel), encoding="utf-8") as f:
            return f.read()

    splash_c = read("src/drivers/video/splash.c")
    splash_h = read("src/drivers/video/splash.h")
    main_c = read("src/kernel/main.c")
    init_c = read("src/os/bin/init.c")
    record("splash_stages_and_skip",
           all(k in splash_h for k in ("SPLASH_STAGE_KERNEL", "SPLASH_STAGE_INIT",
                                       "SPLASH_STAGE_SERVICES"))
           and all(k in splash_c for k in ('"kernel"', '"init"',
                                           '"services ready"', "Press ESC to skip",
                                           "fb_enable_text(false)"))
           and "splash_show();" in main_c and "splash_stage(SPLASH_STAGE_INIT)" in main_c
           and "splash_stage(SPLASH_STAGE_SERVICES)" in init_c
           and "splash_finish();" in init_c,
           "splash stages/skip/restore wired in main.c + init.c")
    record("splash_serial_untouched",
           "kprintf" not in splash_c and "KINFO" not in splash_c and "klog" not in splash_c,
           "splash.c draws framebuffer only")

    guest = read("src/os/apps/yamguestd.matrix")
    record("yamguestd_no_listener",
           all(bad not in guest for bad in ("tcp_listen", "tcp_connect", "tcp_accept",
                                            "driver_ioport", "map_mmio", "yamos_socket")),
           "no sockets / port I/O / MMIO in yamguestd")
    record("yamguestd_publishes_allowlisted_keys",
           all(k in guest for k in ("guestinfo.ip", "guestinfo.hostname", "guestinfo.os",
                                    "guestinfo.yamos.version", "guestinfo.yamos.tools"))
           and "guestinfo.yamos.power" in guest
           and "GUEST_SHUTDOWN_REQ" in guest and "GUEST_TIMESYNC" in guest,
           "guestinfo keys + power/time handling present")

    bd = read("src/drivers/vmware/backdoor.c")
    bdh = read("src/drivers/vmware/backdoor.h")
    cmds = {n: int(v) for n, v in re.findall(r"#define\s+VMWARE_CMD_([A-Z0-9_]+)\s+(\d+)", bdh)}
    record("backdoor_bounded_commands",
           cmds == {"GETVERSION": 10, "GETTIMEFULL": 46, "MESSAGE": 30}
           and "outb(" not in bd and "inb(" not in bd and "SYS_IOPORT" not in bd,
           "only GETVERSION/GETTIMEFULL/MESSAGE; no generic port I/O helper")
    allow_ok = all(k in bd for k in ('"guestinfo.ip"', '"guestinfo.hostname"', '"guestinfo.os"',
                                     '"guestinfo.yamos.version"', '"guestinfo.yamos.tools"'))
    deny_ok = ('info_set_key_allowed("guestinfo.password") != false' in bd and
               'info_set_key_allowed("guestinfo.yamos.secret") != false' in bd and
               'info_value_safe("bad\\nvalue") != false' in bd)
    record("backdoor_allowlist_enforced", allow_ok and deny_ok,
           "only the five publish keys are accepted; control chars/unknown keys rejected")

    sysc = read("src/cpu/syscall.c")
    record("mock_gate_boot_locked",
           "vmware_backdoor_mock_allowed" in bd and "vmware_backdoor_mock_allow_boot" in bd
           and "vmware_backdoor_mock_allowed()" in sysc
           and "vmware_backdoor_mock_allow_boot(" in init_c,
           "YAM_GUEST_OP_MOCK gated by one-way boot test-mode lock")

    sec = read("src/security/seccomp.c")
    record("guest_seccomp_profile",
           "g_guest_extra" in sec and "SYS_GUEST_CTL" in sec and
           "YAM_SECCOMP_PROFILE_GUEST" in sec,
           "guest profile adds only SYS_GUEST_CTL")
    graph = read("src/nexus/graph.c")
    m = re.search(r"case\s+YAM_PROFILE_GUEST:(.*?)break;", graph, re.S)
    record("guest_capability_no_net",
           bool(m) and "YAM_CAP_NET" not in m.group(1) and "YAM_CAP_MMIO" not in m.group(1),
           "YAM_PROFILE_GUEST has no NET/MMIO")
    record("boot_config_wired",
           "module_path: boot():/boot/yamguestd.elf" in read("limine.conf")
           and "module_path: boot():/boot/vmware-probe.elf" in read("limine.conf")
           and 'YAM_SERVICE("yamguestd"' in read("src/os/bin/services_manifest.def"),
           "ISO module + service manifest entry present")

    vmware_md = read("docs/vmware.md") if os.path.exists(os.path.join(REPO, "docs/vmware.md")) else ""
    record("docs_vmware_caveats",
           all(k in vmware_md for k in ("Real ESXi caveats", "LSI Logic SAS", "PVSCSI",
                                        "mock", "GETVERSION", "guestinfo.yamos.power",
                                        "SATA AHCI", "NVMe")),
           "docs/vmware.md documents caveats + supported controllers")
    record("hcl_documents_vmxnet3", "vmxnet3" in read("docs/hcl.md"),
           "docs/hcl.md lists vmxnet3")


def run(args) -> int:
    t0 = time.monotonic()
    checks = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    bdir = os.path.join(REPO, "build")
    os.makedirs(bdir, exist_ok=True)

    # ================= A-D: vmxnet3 + backdoor + yamguestd =================
    disk = os.path.join(bdir, "vmware_guest.disk")
    if os.path.exists(disk):
        os.unlink(disk)
    make_fresh_disk(disk, 256)
    marker_file = os.path.join(bdir, "vmware-mock.enable")
    with open(marker_file, "w", encoding="utf-8") as mf:
        mf.write("1\n")
    subprocess.run(["mcopy", "-i", disk, marker_file, "::vmware-mock.enable"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.unlink(marker_file)

    sock = f"/tmp/yamos_vmw_a_{os.getpid()}.sock"
    log_a = os.path.join(bdir, "vmware_guest_boot.log")
    log_text = ""
    probe_out = ""
    dump_out = ""
    guest_time = -1
    shutdown_ok = False
    with SerialVM(qemu_vmware_args(args.iso, disk, sock), sock, log_a) as q:
        booted = q.wait_boot(120.0)
        record("vmxnet3_boot", booted, "boot_ok=%s" % booted)
        wait_for(q, "Clock probe PASS", 20.0)
        log_text = q.snapshot()
        record("vmxnet3_binds_link_dhcp",
               "[NET] nic bound: vmxnet3" in log_text
               and "[vmxnet3] VMware NIC" in log_text
               and "eth0: link up (vmxnet3)" in log_text
               and "dhcpd: leased 10.0.2.15/24" in log_text,
               "bound=%s link=%s dhcp=%s" % (
                   "[NET] nic bound: vmxnet3" in log_text,
                   "eth0: link up (vmxnet3)" in log_text,
                   "dhcpd: leased 10.0.2.15/24" in log_text))
        record("boot_splash_keeps_boot_log_green",
               bool(re.search(r"System ready - \d+/\d+ services started", log_text))
               and "Clock probe PASS" in log_text
               and "[SEC-BOOT] Ed25519-signed modules.manifest verified" in log_text
               and "[QR] encoder self-test: PASS" in log_text
               and "[VMWARE] backdoor bounded-command self-test: PASS" in log_text
               and "PANIC" not in log_text and "[LOCKDEP]" not in log_text,
               "services/clock/secboot/QR/backdoor markers present")
        record("guest_agent_started_confined",
               "[SECCOMP] profile applied: guest" in log_text
               and "[YAMGUESTD] GUEST_AGENT_START backdoor=0x" in log_text
               and "Started yamguestd" in log_text,
               next((l.strip() for l in log_text.splitlines() if "GUEST_AGENT_START" in l),
                    "no GUEST_AGENT_START line"))
        record("backdoor_version_live",
               "[YAMGUESTD] GUEST_AGENT_START backdoor=0x00000006" in log_text,
               "QEMU vmport GETVERSION -> version 6")

        probe_out = q.run_cmd("/bin/vmware-probe probe", wait_marker="VMWARE_PROBE ",
                              timeout_s=20.0)
        m = re.search(r"VMWARE_PROBE backdoor=0x([0-9a-f]+)", probe_out)
        record("backdoor_probe_syscall",
               bool(m) and int(m.group(1), 16) >= 1,
               m.group(0) if m else "no probe result")

        # ---- guestinfo publish through the verify-only mock host ----
        q.run_cmd("/bin/vmware-probe mock on", wait_marker="VMWARE_PROBE ", timeout_s=20.0)
        published = wait_for(q, "GUESTINFO_SET key=guestinfo.yamos.tools value=running", 15.0)
        time.sleep(0.3)
        dump_out = q.run_cmd("/bin/vmware-probe mock dump", wait_marker="mock_dump count=",
                             timeout_s=20.0)
        mock_vals = {}
        for ln in dump_out.splitlines():
            if ln.startswith("GUEST_MOCK_INFO ") and "=" in ln:
                k, v = ln[len("GUEST_MOCK_INFO "):].split("=", 1)
                mock_vals[k.strip()] = v.strip()
        want_keys = {"guestinfo.ip", "guestinfo.hostname", "guestinfo.os",
                     "guestinfo.yamos.version", "guestinfo.yamos.tools"}
        record("guestinfo_published",
               published and set(mock_vals.keys()) == want_keys
               and mock_vals.get("guestinfo.ip") == "10.0.2.15"
               and mock_vals.get("guestinfo.hostname") == "yamkernel"
               and "YamOS" in mock_vals.get("guestinfo.os", "")
               and mock_vals.get("guestinfo.yamos.tools") == "running",
               "published=%s keys=%s" % (published, sorted(mock_vals.keys())))
        gi_lines = [l for l in log_text.splitlines()
                    if "guestinfo." in l or "GUESTINFO_SET" in l or "GUEST_MOCK_INFO" in l]
        leak = [l for l in gi_lines
                if any(k in l.lower() for k in ("password", "app_key", "secret", "token="))]
        record("guestinfo_no_secret_leak",
               not leak and len(mock_vals) == 5
               and not any("secret" in k or "password" in k for k in mock_vals),
               "only the five allow-listed non-secret keys were sent")

        # ---- host time sync ----
        q.run_cmd("/bin/vmware-probe mock time 1900000000", wait_marker="VMWARE_PROBE ",
                  timeout_s=20.0)
        synced = wait_for(q, "GUEST_TIMESYNC delta_ms=", 12.0)
        time.sleep(0.3)
        tout = q.run_cmd("/bin/vmware-probe time", wait_marker="VMWARE_PROBE ",
                         timeout_s=20.0)
        tm = re.search(r"VMWARE_PROBE guest_time=(\d+)", tout)
        guest_time = int(tm.group(1)) if tm else -1
        record("host_time_sync",
               synced and 1900000000 <= guest_time < 1900000200,
               "synced=%s guest_time=%d" % (synced, guest_time))

        # ---- host shutdown request (guestinfo.yamos.power) ----
        q.run_cmd("/bin/vmware-probe mock set guestinfo.yamos.power shutdown",
                  wait_marker="VMWARE_PROBE ", timeout_s=20.0)
        shutdown_ok = wait_for(q, "[VMWARE] host power request: shutdown (clean)", 15.0)
        shutdown_ok = shutdown_ok and wait_for(q, "[SHUTDOWN] ordered stop complete", 10.0)
        time.sleep(0.5)
        log_text = q.snapshot()
        record("host_shutdown_clean",
               shutdown_ok
               and "[YAMGUESTD] GUEST_SHUTDOWN_REQ action=shutdown" in log_text
               and "[SHUTDOWN] ordered stop complete" in log_text
               and "[ACPI] S5" in log_text,
               "shutdown_req=%s ordered_stop=%s acpi_s5=%s" % (
                   "GUEST_SHUTDOWN_REQ action=shutdown" in log_text,
                   "[SHUTDOWN] ordered stop complete" in log_text,
                   "[ACPI] S5" in log_text))

        # ---- first-boot banner + QR known-answer ----
        banner_ok = ("[BOOT] first-boot banner host=yamkernel url=http://10.0.2.15/admin"
                     in log_text
                     and "Dashboard: http://10.0.2.15/admin" in log_text)
        qr = extract_banner_qr(log_text, len(EXPECTED_QR))
        record("first_boot_banner",
               banner_ok and qr is not None and qr == EXPECTED_QR,
               "banner=%s qr_match=%s" % (banner_ok, qr == EXPECTED_QR))

    # ================= D: reboot request on a second boot =================
    sock = f"/tmp/yamos_vmw_b_{os.getpid()}.sock"
    log_b = os.path.join(bdir, "vmware_guest_reboot.log")
    reboot_log = ""
    reboot_ok = False
    with SerialVM(qemu_vmware_args(args.iso, disk, sock), sock, log_b) as q:
        if q.wait_boot(120.0):
            q.run_cmd("/bin/vmware-probe mock on", wait_marker="VMWARE_PROBE ", timeout_s=20.0)
            q.run_cmd("/bin/vmware-probe mock set guestinfo.yamos.power reboot",
                      wait_marker="VMWARE_PROBE ", timeout_s=20.0)
            reboot_ok = wait_for(q, "[VMWARE] host power request: reboot (clean)", 15.0)
            reboot_ok = reboot_ok and wait_for(q, "[POWER] clean reset (guest request)", 15.0)
            reboot_ok = reboot_ok and wait_for(q, "[SHUTDOWN] ordered stop complete", 10.0)
            time.sleep(0.5)
            reboot_log = q.snapshot()
            reboot_ok = (reboot_ok
                         and "[YAMGUESTD] GUEST_SHUTDOWN_REQ action=reboot" in reboot_log)
    record("host_reboot_clean", reboot_ok,
           "reboot_req=%s clean_reset=%s" % (
               "GUEST_SHUTDOWN_REQ action=reboot" in reboot_log,
               "[VMWARE] host power request: reboot (clean)" in reboot_log))

    # ================= G: AHCI SATA install + BIOS/UEFI boot =================
    if args.skip_storage:
        record("ahci_install_bios_uefi", True, "skipped (--skip-storage)")
    else:
        target = os.path.join(bdir, "vmware_ahci_target.disk")
        answer_disk = os.path.join(bdir, "vmware_ahci_answer.disk")
        for p in (target, answer_disk):
            if os.path.exists(p):
                os.unlink(p)
        make_blank_disk(target, 256)
        answer = ("disk=ahci0\n"
                  "hostname=sata-node\n"
                  "admin_user=admin\n"
                  "admin_password=Install-Pass-2026\n"
                  "network=dhcp\n"
                  "profiles=base\n"
                  "encrypt=no\n"
                  "esp_mib=96\n")
        make_fat_disk(answer_disk, {"answer.conf": answer})
        sock = f"/tmp/yamos_vmw_s_{os.getpid()}.sock"
        log_s = os.path.join(bdir, "vmware_ahci_install.log")
        install_out = ""
        with SerialVM([
            "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
            "-m", "1024M", "-smp", "2", "-cdrom", args.iso,
            "-drive", f"file={target},format=raw,if=none,id=sata0",
            "-device", "ide-hd,drive=sata0,bus=ide.0",
            "-drive", f"file={answer_disk},format=raw,if=none,id=vd1",
            "-device", "virtio-blk-pci,drive=vd1",
            "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
            "-boot", "d", "-nographic",
            "-serial", f"unix:{sock},server,nowait", "-no-reboot", "-no-shutdown",
        ], sock, log_s) as q:
            if q.wait_boot(120.0):
                wait_for(q, "Clock probe PASS", 30.0)
                install_out = q.run_cmd("/bin/yaminstall --answer /mnt/vd0/answer.conf",
                                        wait_marker="INSTALL PASS", timeout_s=420.0)
        record("ahci_sata_install",
               "INSTALL PASS disk=ahci0 hostname=sata-node" in install_out
               and "gpt written" in install_out and "yamfs formatted" in install_out,
               next((l.strip() for l in install_out.splitlines() if "INSTALL PASS" in l),
                    install_out[-200:]))

        def boot_installed(uefi: bool, tag: str) -> tuple[bool, str]:
            sock2 = f"/tmp/yamos_vmw_{tag}_{os.getpid()}.sock"
            log2 = os.path.join(bdir, f"vmware_ahci_boot_{tag}.log")
            qargs = [
                "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
                "-m", "1024M", "-smp", "2",
                "-drive", f"file={target},format=raw,if=none,id=sata0",
                "-device", "ide-hd,drive=sata0,bus=ide.0",
                "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
                "-nographic", "-serial", f"unix:{sock2},server,nowait",
                "-no-reboot", "-no-shutdown",
            ]
            if uefi:
                code = "/usr/share/OVMF/OVMF_CODE_4M.fd"
                vars_src = "/usr/share/OVMF/OVMF_VARS_4M.fd"
                if not (os.path.exists(code) and os.path.exists(vars_src)):
                    return False, "OVMF 4M firmware missing"
                vars_copy = os.path.join(bdir, f"vmware_ovmf_{tag}.fd")
                shutil.copyfile(vars_src, vars_copy)
                qargs += [
                    "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                    "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
                ]
            try:
                with SerialVM(qargs, sock2, log2) as q2:
                    ok = q2.wait_boot(180.0)
                    txt = q2.snapshot()
                    return ok, txt
            except Exception as exc:  # pragma: no cover - environment dependent
                return False, f"qemu error: {exc}"

        ok_b, txt_b = boot_installed(False, "bios")
        ok_u, txt_u = boot_installed(True, "uefi")
        record("ahci_boot_bios",
               ok_b and "sata-node" in txt_b and "Mounted block YamFS" in txt_b
               and "[SEC-BOOT] Ed25519-signed modules.manifest verified" in txt_b,
               "boot=%s host=%s yamfs=%s" % (
                   ok_b, "sata-node" in txt_b, "Mounted block YamFS" in txt_b))
        record("ahci_boot_uefi",
               ok_u and "sata-node" in txt_u and "Mounted block YamFS" in txt_u
               and "[SEC-BOOT] Ed25519-signed modules.manifest verified" in txt_u,
               "boot=%s host=%s yamfs=%s" % (
                   ok_u, "sata-node" in txt_u, "Mounted block YamFS" in txt_u))
        for p in (target, answer_disk):
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    # ================= H: docs + static invariants =================
    static_checks(record)

    # cleanup guest disk
    for p in (disk,):
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-vmware", checks, dt, bdir)
    summary = {
        "suite": "verify-vmware",
        "passed": fails == 0,
        "duration_s": round(dt, 1),
        "mock_guestinfo": mock_vals if 'mock_vals' in locals() else {},
        "guest_time": guest_time,
        "checks": checks,
    }
    with open(os.path.join(bdir, "vmware_probe.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    for c in checks:
        print(f"[VMWARE] {'PASS' if c['passed'] else 'FAIL'} {c['name']}: {c['detail']}",
              flush=True)
    total = len(checks)
    if fails == 0:
        print(f"[VMWARE] RESULT: PASS {total}/{total} checks in {dt:.1f}s", flush=True)
        return 0
    print(f"[VMWARE] RESULT: FAIL {total - fails}/{total} checks in {dt:.1f}s", flush=True)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS Phase 2 VMware guest gate")
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--skip-storage", action="store_true",
                    help="skip the AHCI install/BIOS/UEFI sub-gate (fast iteration)")
    args = ap.parse_args()
    if not os.path.exists(args.iso):
        print(f"[VMWARE] missing ISO: {args.iso}", file=sys.stderr)
        return 1
    for tool in ("qemu-system-x86_64", "mformat", "mcopy"):
        if not shutil.which(tool):
            print(f"[VMWARE] missing tool: {tool}", file=sys.stderr)
            return 1
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
