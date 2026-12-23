#!/usr/bin/env python3
"""
YamOS Phase 10 t1 — Disk installer verification gate (`make verify-installer`).

Exercises the real installer (`/bin/yaminstall`) end to end on fresh blank
virtio disks under QEMU:

  A. Unattended answer-file install (`--answer`):
       * plan validation (`--print-plan`) and negative validation (bad answer
         file must fail closed),
       * GPT partitioning (ESP + BIOS boot + YamFS), Limine BIOS stage install,
         FAT32 ESP payload, YamFS format, config/Argon2id admin provisioning,
       * `INSTALL PASS` marker.
  B. Boot the installed disk under BIOS (Limine) with no install media:
       * signed modules.manifest verified, ESP + YamFS auto-mounted, hostname
         from install.conf applied, `install.conf`/`services.conf`/`net.conf`
         contents, admin login verified through authd (Argon2id), DB/web
         service profiles enabled.
  C. Boot the installed disk under UEFI (OVMF) to prove the deployed
       `BOOTX64.EFI` + `limine.conf` path works too.
  D. Full-screen TUI install (`--tui`) driven over the serial console with
       ANSI arrow keys and typed fields; boot the resulting disk and verify the
       TUI-entered hostname/profiles.
  E. Encrypted YamFS option (`encrypt=yes`) formats and populates the target
       volume through the ChaCha20-Poly1305 volume-crypto path.

Writes `build/report-verify-installer.json` / `.xml` and
`build/installer_probe.json`, and prints `[INSTALLER] RESULT: PASS n/n`.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p11_probe import SerialVM  # noqa: E402
from test_report import write_reports  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECTOR = 512
MIB = 1024 * 1024


def make_fat_disk(path: str, files: dict[str, str], size_mib: int = 40) -> None:
    with open(path, "wb") as f:
        f.truncate(size_mib * MIB)
    subprocess.run(["mformat", "-i", path, "-F", "-c", "1", "-v", "ANSWER", "::"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for name, content in files.items():
        tmp = tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8")
        tmp.write(content)
        tmp.close()
        try:
            subprocess.run(["mcopy", "-i", path, tmp.name, f"::/{name}"],
                           check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        finally:
            os.unlink(tmp.name)


def make_blank_disk(path: str, size_mib: int) -> None:
    with open(path, "wb") as f:
        f.truncate(size_mib * MIB)


def qemu_args_iso(iso: str, target: str, answer_disk: str | None,
                  sock: str) -> list[str]:
    args = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
        "-m", "1024M", "-smp", "2", "-cdrom", iso,
        "-drive", f"file={target},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-boot", "d", "-nographic",
        "-serial", f"unix:{sock},server,nowait", "-no-reboot", "-no-shutdown",
    ]
    if answer_disk:
        args += [
            "-drive", f"file={answer_disk},format=raw,if=none,id=vd1",
            "-device", "virtio-blk-pci,drive=vd1",
        ]
    return args


def qemu_args_installed(target: str, sock: str, uefi: bool = False) -> list[str]:
    args = [
        "qemu-system-x86_64", "-machine", "q35", "-cpu", "Skylake-Client",
        "-m", "1024M", "-smp", "2",
        "-drive", f"file={target},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-nographic", "-serial", f"unix:{sock},server,nowait",
        "-no-reboot", "-no-shutdown",
    ]
    if uefi:
        code = "/usr/share/OVMF/OVMF_CODE_4M.fd"
        vars_src = "/usr/share/OVMF/OVMF_VARS_4M.fd"
        vars_copy = os.path.join(REPO, "build", "installer_ovmf_vars.fd")
        shutil.copyfile(vars_src, vars_copy)
        args += [
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}",
        ]
    return args


def wait_text(q: SerialVM, needle: str, timeout_s: float, start: int = 0) -> str:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        txt = q.snapshot()[start:]
        if needle in txt:
            return txt
        time.sleep(0.15)
    return q.snapshot()[start:]


def send_keys(q: SerialVM, data: str, delay: float = 0.12) -> None:
    i = 0
    while i < len(data):
        if data[i] == "\x1b" and i + 2 < len(data) and data[i + 1] == "[":
            q.sock.sendall(data[i:i + 3].encode("utf-8"))
            i += 3
        else:
            q.sock.sendall(data[i].encode("utf-8"))
            i += 1
        time.sleep(delay)


def wait_boot_installed(q: SerialVM, timeout_s: float = 120.0) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        t = q.snapshot()
        if "System ready -" in t and ("yam@kernel" in t or "First boot?" in t):
            time.sleep(0.5)
            return True, t
        time.sleep(0.2)
    return False, q.snapshot()


def run(args) -> int:
    t0 = time.monotonic()
    checks = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})

    bdir = os.path.join(REPO, "build")
    os.makedirs(bdir, exist_ok=True)
    target = os.path.join(bdir, "inst_target.disk")
    target2 = os.path.join(bdir, "inst_target2.disk")
    target3 = os.path.join(bdir, "inst_target3.disk")
    answer_disk = os.path.join(bdir, "inst_answer.disk")
    for p in (target, target2, target3, answer_disk):
        if os.path.exists(p):
            os.unlink(p)

    good_answer = (
        "disk=vd0\n"
        "hostname=inst-node\n"
        "admin_user=admin\n"
        "admin_password=Install-Pass-2026\n"
        "network=dhcp\n"
        "profiles=base,web,db,ops\n"
        "encrypt=no\n"
        "esp_mib=96\n"
    )
    bad_answer = (
        "disk=vd0\nhostname=bad\nadmin_user=admin\nadmin_password=short\n"
    )
    enc_answer = (
        "disk=vd0\n"
        "hostname=enc-node\n"
        "admin_user=admin\n"
        "admin_password=Encrypt-Pass-2026\n"
        "network=dhcp\n"
        "profiles=base\n"
        "encrypt=yes\n"
        "volume_passphrase=Vol-Secret-2026\n"
        "esp_mib=96\n"
    )

    # ================= A: unattended install on a fresh disk =================
    make_blank_disk(target, 256)
    make_fat_disk(answer_disk, {"answer.conf": good_answer, "bad.conf": bad_answer,
                                "enc.conf": enc_answer})
    sock = f"/tmp/yamos_inst_a_{os.getpid()}.sock"
    log_a = os.path.join(bdir, "installer_unattended.log")
    out_plan = ""
    out_bad = ""
    out_inst = ""
    boot_a = False
    with SerialVM(qemu_args_iso(args.iso, target, answer_disk, sock), sock, log_a) as q:
        boot_a = q.wait_boot(120.0)
        if boot_a:
            out_plan = q.run_cmd("/bin/yaminstall --print-plan /mnt/vd1/answer.conf",
                                 wait_marker="PLAN PASS", timeout_s=30.0)
            out_bad = q.run_cmd("/bin/yaminstall --answer /mnt/vd1/bad.conf",
                                wait_marker="INSTALL FAIL", timeout_s=30.0)
            out_inst = q.run_cmd("/bin/yaminstall --answer /mnt/vd1/answer.conf",
                                 wait_marker="INSTALL PASS", timeout_s=420.0)
    record("install_media_boots", boot_a, "boot_ok=%s" % boot_a)
    record("answer_plan_valid", "PLAN PASS" in out_plan
           and "hostname=inst-node" in out_plan
           and "profiles=base,web,db,ops" in out_plan,
           next((l.strip() for l in out_plan.splitlines() if "PLAN " in l), "no plan line"))
    record("answer_plan_rejects_bad",
           "INSTALL FAIL" in out_bad and "invalid_plan" in out_bad
           and "admin_password" in out_bad,
           next((l.strip() for l in out_bad.splitlines() if "INSTALL FAIL" in l), "no fail line"))
    record("unattended_install_pass",
           "INSTALL PASS" in out_inst and "disk=vd0" in out_inst
           and "hostname=inst-node" in out_inst,
           next((l.strip() for l in out_inst.splitlines() if "INSTALL PASS" in l),
                out_inst[-200:]))
    record("unattended_steps",
           all(k in out_inst for k in (
               "gpt written", "limine bios stages installed", "esp fat32 formatted",
               "esp populated", "yamfs formatted", "admin account provisioned")),
           "steps=" + ",".join(k for k in (
               "gpt written", "limine bios stages installed", "esp fat32 formatted",
               "esp populated", "yamfs formatted", "admin account provisioned")
               if k in out_inst))

    # ================= B: BIOS boot from installed disk =================
    sock = f"/tmp/yamos_inst_b_{os.getpid()}.sock"
    log_b = os.path.join(bdir, "installer_boot_bios.log")
    boot_b = False
    b_full = ""
    b_conf = ""
    b_serv = ""
    b_login = ""
    b_services = ""
    with SerialVM(qemu_args_installed(target, sock, uefi=False), sock, log_b) as q:
        boot_b, b_full = wait_boot_installed(q, 120.0)
        if boot_b:
            b_conf = q.run_cmd("cat /etc/yamos/install.conf", wait_marker="boot_uefi=",
                               timeout_s=20.0)
            b_serv = q.run_cmd("cat /etc/yamos/services.conf", wait_marker="yamweb=",
                               timeout_s=20.0)
            b_services = q.run_cmd("cat /proc/services", wait_marker="faults total=",
                                   timeout_s=20.0)
            # Interactive Argon2id login through the console
            with q._lock:
                start = len(q.text)
            q.sock.sendall(b"login admin\r")
            wait_text(q, "password:", 10.0, start)
            q.sock.sendall(b"Install-Pass-2026\r")
            b_login = wait_text(q, "Login ok:", 20.0, start)
            time.sleep(0.4)
            b_full = q.snapshot()
    record("bios_installed_disk_boots", boot_b and "YamOS v1.0.0-LTS" in b_full,
           f"boot={boot_b}")
    record("installed_signed_boot",
           "[SEC-BOOT] Ed25519-signed modules.manifest verified" in b_full
           and "Mounted block YamFS" in b_full
           and "Scoped FatFs ESP" in b_full,
           "manifest=%s yamfs=%s esp=%s" % (
               "[SEC-BOOT] Ed25519-signed modules.manifest verified" in b_full,
               "Mounted block YamFS" in b_full,
               "Scoped FatFs ESP" in b_full))
    record("installed_hostname_applied",
           "inst-node" in b_full and "inst-node" in b_conf,
           next((l.strip() for l in b_conf.splitlines() if "hostname=" in l), "no hostname"))
    record("installed_conf_layout",
           all(k in b_conf for k in ("installer=yaminstall", "layout=gpt",
                                     "profiles=base,web,db,ops", "boot_bios=limine",
                                     "boot_uefi=limine", "encrypt=no")),
           f"bytes={len(b_conf)}")
    record("installed_profiles_services",
           all(k in b_serv for k in ("pg16d=1", "mysqld=1", "yamweb=1", "yamweb-app=1")),
           b_serv.replace("\n", " ")[:160])
    record("installed_services_started",
           all(any(l.startswith(s + " ") and "running" in l
                   for l in b_services.splitlines())
               for s in ("pg16d", "mysqld", "yamweb", "yamweb-app")),
           "checked /proc/services for pg16d/mysqld/yamweb/yamweb-app")
    record("installed_admin_login_argon2id",
           "Login ok: admin@inst-node (admin)" in b_login,
           next((l.strip() for l in b_login.splitlines() if "Login ok" in l),
                b_login[-160:]))
    record("installed_boot_zero_faults",
           "PANIC" not in b_full and "Kernel EXCEPTION" not in b_full
           and "[LOCKDEP]" not in b_full,
           "faults_markers=%d" % sum(b_full.count(x) for x in
                                     ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")))

    # ================= C: UEFI boot from installed disk =================
    sock = f"/tmp/yamos_inst_c_{os.getpid()}.sock"
    log_c = os.path.join(bdir, "installer_boot_uefi.log")
    boot_c = False
    c_full = ""
    try:
        with SerialVM(qemu_args_installed(target, sock, uefi=True), sock, log_c) as q:
            boot_c, c_full = wait_boot_installed(q, 180.0)
    except Exception as exc:  # pragma: no cover - environment dependent
        c_full = f"qemu error: {exc}"
    record("uefi_installed_disk_boots",
           boot_c and "YamOS v1.0.0-LTS" in c_full and "inst-node" in c_full,
           f"boot={boot_c}")

    # ================= D: TUI install on a second fresh disk =================
    make_blank_disk(target2, 192)
    sock = f"/tmp/yamos_inst_d_{os.getpid()}.sock"
    log_d = os.path.join(bdir, "installer_tui.log")
    tui_out = ""
    tui_boot = False
    with SerialVM(qemu_args_iso(args.iso, target2, None, sock), sock, log_d) as q:
        tui_boot = q.wait_boot(120.0)
        if tui_boot:
            q.sock.sendall(b"/bin/yaminstall --tui\r")
            tui_screen = wait_text(q, "Installer (TUI)", 30.0)
            # Hostname field: clear default "yamos" and type "tui-node"
            send_keys(q, "\x1b[B")                 # Down -> Hostname
            send_keys(q, "\x7f" * 5)               # erase "yamos"
            send_keys(q, "tui-node")
            send_keys(q, "\x1b[B")                 # Down -> Admin user
            send_keys(q, "\x1b[B")                 # Down -> Admin password
            send_keys(q, "TuiPass-2026")
            send_keys(q, "\x1b[B")                 # Down -> Network
            send_keys(q, "\x1b[B")                 # Down -> Profiles
            send_keys(q, ",web")
            for _ in range(3):                     # Encrypt, Volpass, Install
                send_keys(q, "\x1b[B")
            time.sleep(0.3)
            q.sock.sendall(b"\r")
            tui_out = wait_text(q, "INSTALL PASS", 420.0)
            if "INSTALL PASS" not in tui_out:
                tui_out += q.snapshot()
    record("tui_installer_renders", tui_boot and "Installer (TUI)" in (tui_out + log_d),
           f"boot={tui_boot}")
    record("tui_install_pass",
           "INSTALL PASS" in tui_out and "hostname=tui-node" in tui_out
           and "profiles=base,web" in tui_out,
           next((l.strip() for l in tui_out.splitlines() if "INSTALL PASS" in l),
                tui_out[-200:]))

    sock = f"/tmp/yamos_inst_d2_{os.getpid()}.sock"
    log_d2 = os.path.join(bdir, "installer_boot_tui.log")
    boot_d2 = False
    d2_full = ""
    d2_conf = ""
    with SerialVM(qemu_args_installed(target2, sock, uefi=False), sock, log_d2) as q:
        boot_d2, d2_full = wait_boot_installed(q, 120.0)
        if boot_d2:
            d2_conf = q.run_cmd("cat /etc/yamos/install.conf", wait_marker="boot_uefi=",
                                timeout_s=20.0)
    record("tui_installed_disk_boots",
           boot_d2 and "tui-node" in d2_full and "hostname=tui-node" in d2_conf
           and "profiles=base,web" in d2_conf,
           f"boot={boot_d2} conf={len(d2_conf)}b")

    # ================= E: encrypted YamFS option =================
    make_blank_disk(target3, 256)
    sock = f"/tmp/yamos_inst_e_{os.getpid()}.sock"
    log_e = os.path.join(bdir, "installer_encrypted.log")
    enc_out = ""
    enc_boot = False
    with SerialVM(qemu_args_iso(args.iso, target3, answer_disk, sock), sock, log_e) as q:
        enc_boot = q.wait_boot(120.0)
        if enc_boot:
            enc_out = q.run_cmd("/bin/yaminstall --answer /mnt/vd1/enc.conf",
                                wait_marker="INSTALL PASS", timeout_s=420.0)
    record("encrypted_volume_install",
           enc_boot and "INSTALL PASS" in enc_out and "encrypted=yes" in enc_out
           and "encrypt=yes" in enc_out and "hostname=enc-node" in enc_out,
           next((l.strip() for l in enc_out.splitlines() if "INSTALL PASS" in l),
                enc_out[-200:]))

    # ---- cleanup scratch disks ----
    for p in (target, target2, target3, answer_disk):
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-installer", checks, dt, bdir)
    summary = {
        "suite": "verify-installer",
        "passed": fails == 0,
        "duration_s": round(dt, 1),
        "checks": checks,
    }
    with open(os.path.join(bdir, "installer_probe.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    for c in checks:
        print(f"[INSTALLER] {'PASS' if c['passed'] else 'FAIL'} {c['name']}: {c['detail']}",
              flush=True)
    total = len(checks)
    if fails == 0:
        print(f"[INSTALLER] RESULT: PASS {total}/{total} checks in {dt:.1f}s", flush=True)
        return 0
    print(f"[INSTALLER] RESULT: FAIL {total - fails}/{total} checks in {dt:.1f}s", flush=True)
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS installer probe gate")
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    args = ap.parse_args()
    if not os.path.exists(args.iso):
        print(f"[INSTALLER] missing ISO: {args.iso}", file=sys.stderr)
        return 1
    for tool in ("qemu-system-x86_64", "mformat", "mcopy"):
        if not shutil.which(tool):
            print(f"[INSTALLER] missing tool: {tool}", file=sys.stderr)
            return 1
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
