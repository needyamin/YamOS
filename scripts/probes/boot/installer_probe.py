#!/usr/bin/env python3
"""
YamOS Phase 10 t1 + 1.1 Phase 3 — Disk installer verification gate
(`make verify-installer`).

Exercises the real installer (`/bin/yaminstall`) end to end on fresh blank
virtio disks under QEMU:

  A. Unattended answer-file install (`--answer`):
       * plan validation (`--print-plan`) and negative validation (bad answer
         file must fail closed),
       * Phase 3 safe defaults: encryption on by default (an answer file
         without `encrypt=` must fail without a passphrase), `spid3rweb=yes`
         and `remote_tunnel=no` defaults, bad booleans rejected,
       * GPT partitioning (ESP + BIOS boot + YamFS), Limine BIOS stage install,
         FAT32 ESP payload, YamFs format, config/Argon2id admin provisioning,
       * `INSTALL PASS` marker.
  B. Boot the installed disk under BIOS (Limine) with no install media:
       * signed modules.manifest verified, ESP + YamFS auto-mounted, hostname
         from install.conf applied, `install.conf`/`services.conf`/`net.conf`
         contents, admin login verified through authd (Argon2id), DB/web
         service profiles enabled,
       * Phase 3 opt-in config files (`spid3rweb.toml` enabled=1,
         `yamtunnel.toml` enabled=0) and default-off guarantee (no new
         service entries in services.conf / /proc/services),
       * Phase 3 console first-run wizard (`wizard`): skip + quit/resume,
         password change, timezone, Spid3rWeb opt-in, tunnel default off,
         persisted state in onboarding.conf, login with the new password.
  C. Boot the installed disk under UEFI (OVMF) to prove the deployed
       `BOOTX64.EFI` + `limine.conf` path works too.
  D. Phase 3 step-based TUI install (`--tui`) driven over the serial console:
       * branded header + 6-step rail, keyboard-only navigation,
       * live validation error for an empty volume passphrase,
       * Esc back + Tab forward, review summary, default-safe options,
       * encryption on by default, boot prompt for the passphrase on the
         installed disk, hostname/profiles/options applied.
  E. Encrypted YamFS option (`encrypt=yes`) via answer file formats and
       populates the target volume through the ChaCha20-Poly1305 path.

Writes `build/report-verify-installer.json` / `.xml` and
`build/installer_probe.json`, and prints `[INSTALLER] RESULT: PASS n/n`.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.probes.network.lts_certification_probe import SerialVM  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SECTOR = 512
MIB = 1024 * 1024
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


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


def wait_new(q: SerialVM, needle: str, timeout_s: float, since: int) -> str:
    """Wait for `needle` in output produced after stripped-snapshot offset `since`."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        txt = q.snapshot()[since:]
        if needle in txt:
            return txt
        time.sleep(0.12)
    return q.snapshot()[since:]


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


def send_line(q: SerialVM, data: str, delay: float = 0.05) -> None:
    for ch in data:
        q.sock.sendall(ch.encode("utf-8"))
        time.sleep(delay)
    q.sock.sendall(b"\r")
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


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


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
    # Phase 3: no encrypt= key -> encryption defaults ON, so a passphrase is required.
    enc_default_answer = (
        "disk=vd0\nhostname=encdef\nadmin_user=admin\n"
        "admin_password=Install-Pass-2026\nnetwork=dhcp\nprofiles=base\n"
    )
    bad_bool_answer = (
        "disk=vd0\nhostname=badbool\nadmin_user=admin\n"
        "admin_password=Install-Pass-2026\nnetwork=dhcp\nprofiles=base\n"
        "encrypt=no\nremote_tunnel=maybe\n"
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

    # ---- static Phase 3 checks (no QEMU needed) ----
    try:
        src = open(os.path.join(REPO, "src/os/apps/yaminstall.c"), encoding="utf-8").read()
    except OSError:
        src = ""
    tui_tokens = ["First-run installer", "Keyboard-only setup", "Step %d/6",
                  "Up/Down field", "Esc back", "Space toggle", "fits 80x24",
                  "Volume passphrase must be at least 8 characters",
                  "tui_validate_step", "yes (recommended)", "no (default off)"]
    record("tui_static_design",
           all(t in src for t in tui_tokens),
           "missing=" + ",".join(t for t in tui_tokens if t not in src))
    record("safe_defaults_static",
           all(t in src for t in ("p->encrypt = 1;", "p->spid3rweb = 1;",
                                  "p->remote_tunnel = 0;",
                                  "spid3rweb.toml", "yamtunnel.toml")),
           "default-on/off + toml writers present")

    # ================= A: unattended install on a fresh disk =================
    make_blank_disk(target, 256)
    make_fat_disk(answer_disk, {"answer.conf": good_answer, "bad.conf": bad_answer,
                                "enc.conf": enc_answer,
                                "enc_default.conf": enc_default_answer,
                                "bad_bool.conf": bad_bool_answer})
    sock = f"/tmp/yamos_inst_a_{os.getpid()}.sock"
    log_a = os.path.join(bdir, "installer_unattended.log")
    out_plan = ""
    out_bad = ""
    out_inst = ""
    out_encdef = ""
    out_badbool = ""
    boot_a = False
    with SerialVM(qemu_args_iso(args.iso, target, answer_disk, sock), sock, log_a) as q:
        boot_a = q.wait_boot(120.0)
        if boot_a:
            out_plan = q.run_cmd("/bin/yaminstall --print-plan /mnt/vd1/answer.conf",
                                 wait_marker="PLAN PASS", timeout_s=30.0)
            out_bad = q.run_cmd("/bin/yaminstall --answer /mnt/vd1/bad.conf",
                                wait_marker="INSTALL FAIL", timeout_s=30.0)
            out_encdef = q.run_cmd("/bin/yaminstall --print-plan /mnt/vd1/enc_default.conf",
                                   wait_marker="PLAN FAIL", timeout_s=30.0)
            out_badbool = q.run_cmd("/bin/yaminstall --print-plan /mnt/vd1/bad_bool.conf",
                                    wait_marker="PLAN FAIL", timeout_s=30.0)
            out_inst = q.run_cmd("/bin/yaminstall --answer /mnt/vd1/answer.conf",
                                 wait_marker="INSTALL PASS", timeout_s=420.0)
    record("install_media_boots", boot_a, "boot_ok=%s" % boot_a)
    record("answer_plan_valid", "PLAN PASS" in out_plan
           and "hostname=inst-node" in out_plan
           and "profiles=base,web,db,ops" in out_plan
           and "spid3rweb=yes" in out_plan and "remote_tunnel=no" in out_plan,
           next((l.strip() for l in out_plan.splitlines() if "PLAN " in l), "no plan line"))
    record("answer_plan_rejects_bad",
           "INSTALL FAIL" in out_bad and "invalid_plan" in out_bad
           and "admin_password" in out_bad,
           next((l.strip() for l in out_bad.splitlines() if "INSTALL FAIL" in l), "no fail line"))
    record("answer_encrypt_default_on",
           "PLAN FAIL" in out_encdef and "volume_passphrase" in out_encdef,
           next((l.strip() for l in out_encdef.splitlines() if "PLAN FAIL" in l), "no fail line"))
    record("answer_rejects_bad_boolean",
           "PLAN FAIL" in out_badbool and "remote_tunnel" in out_badbool,
           next((l.strip() for l in out_badbool.splitlines() if "PLAN FAIL" in l), "no fail line"))
    record("unattended_install_pass",
           "INSTALL PASS" in out_inst and "disk=vd0" in out_inst
           and "hostname=inst-node" in out_inst
           and "spid3rweb=yes" in out_inst and "remote_tunnel=no" in out_inst,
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
    b_s3w = ""
    b_tun = ""
    wiz_resume = ""
    wiz_out = ""
    wiz_state = ""
    wiz_tz = ""
    wiz_login = ""
    with SerialVM(qemu_args_installed(target, sock, uefi=False), sock, log_b) as q:
        boot_b, b_full = wait_boot_installed(q, 120.0)
        if boot_b:
            b_conf = q.run_cmd("cat /etc/yamos/install.conf", wait_marker="boot_uefi=",
                               timeout_s=20.0)
            b_serv = q.run_cmd("cat /etc/yamos/services.conf", wait_marker="yamweb=",
                               timeout_s=20.0)
            b_services = q.run_cmd("cat /proc/services", wait_marker="faults total=",
                                   timeout_s=20.0)
            b_s3w = q.run_cmd("cat /etc/yamos/spid3rweb.toml", wait_marker="install_from_source=",
                              timeout_s=20.0)
            b_tun = q.run_cmd("cat /etc/yamos/yamtunnel.toml", wait_marker="mode=outbound",
                              timeout_s=20.0)
            # Interactive Argon2id login through the console
            with q._lock:
                start = len(q.text)
            q.sock.sendall(b"login admin\r")
            wait_text(q, "password:", 10.0, start)
            q.sock.sendall(b"Install-Pass-2026\r")
            b_login = wait_text(q, "Login ok:", 20.0, start)
            time.sleep(0.4)

            # ---- Phase 3 console wizard: skip, quit/resume, complete ----
            since = len(q.snapshot())
            send_line(q, "wizard")
            wait_new(q, "first-run wizard", 10.0, since)
            since = len(q.snapshot())
            send_line(q, "skip")
            wait_new(q, "2/5 Admin password", 10.0, since)
            since = len(q.snapshot())
            send_line(q, "q")
            wait_new(q, "saved at step 2/5", 10.0, since)
            since = len(q.snapshot())
            send_line(q, "wizard")
            wiz_resume = wait_new(q, "Resuming at step 2/5", 10.0, since)
            wiz_start = since
            since = len(q.snapshot())
            send_line(q, "Wizard-Pass-2026")
            wait_new(q, "confirm password:", 10.0, since)
            since = len(q.snapshot())
            send_line(q, "Wizard-Pass-2026")
            wait_new(q, "3/5 TOTP", 15.0, since)
            since = len(q.snapshot())
            send_line(q, "n")
            wait_new(q, "4/5 Timezone", 10.0, since)
            since = len(q.snapshot())
            send_line(q, "Asia/Dhaka")
            wait_new(q, "5/5 Spid3rWeb", 10.0, since)
            since = len(q.snapshot())
            send_line(q, "")
            wait_new(q, "enable remote tunnel opt-in?", 10.0, since)
            since = len(q.snapshot())
            send_line(q, "")
            wait_new(q, "[WIZARD] complete", 15.0, since)
            wiz_out = q.snapshot()[wiz_start:]
            wiz_state = q.run_cmd("cat /etc/yamos/onboarding.conf",
                                  wait_marker="proxmox_endpoint=", timeout_s=20.0)
            wiz_tz = q.run_cmd("cat /etc/yamos/timezone",
                               wait_marker="offset_min=", timeout_s=20.0)
            # prove the new password works
            since = len(q.snapshot())
            send_line(q, "logout")
            wait_new(q, "Logged out", 10.0, since)
            since = len(q.snapshot())
            q.sock.sendall(b"login admin\r")
            wait_new(q, "password:", 10.0, since)
            since = len(q.snapshot())
            q.sock.sendall(b"Wizard-Pass-2026\r")
            wiz_login = wait_new(q, "Login ok:", 20.0, since)
            time.sleep(0.4)
            b_full = q.snapshot()
    record("bios_installed_disk_boots", boot_b and "YamOS v1.1.0" in b_full,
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
                                     "boot_uefi=limine", "encrypt=no",
                                     "spid3rweb=yes", "remote_tunnel=no")),
           f"bytes={len(b_conf)}")
    record("installed_profiles_services",
           all(k in b_serv for k in ("ysbased=1", "yamweb=1", "yamweb-app=1")),
           b_serv.replace("\n", " ")[:160])
    record("installed_services_started",
           all(any(l.startswith(s + " ") and "running" in l
                   for l in b_services.splitlines())
               for s in ("ysbased", "yamweb", "yamweb-app")),
           "checked /proc/services for ysbased/yamweb/yamweb-app")
    record("installed_safe_options",
           "spid3rweb=yes" in b_conf and "remote_tunnel=no" in b_conf
           and "enabled=1" in b_s3w and "enabled=0" in b_tun,
           f"spid3rweb={len(b_s3w)}b yamtunnel={len(b_tun)}b")
    record("installed_default_off_services",
           "spid3rwebd" not in b_serv and "yamtunnel" not in b_serv
           and "spid3rwebd" not in b_services and "yamtunnel" not in b_services,
           "no spid3rwebd/yamtunnel in services.conf or /proc/services")
    record("installed_admin_login_argon2id",
           "Login ok: admin@inst-node (admin)" in b_login,
           next((l.strip() for l in b_login.splitlines() if "Login ok" in l),
                b_login[-160:]))
    record("console_wizard_skip_resume",
           "Resuming at step 2/5" in wiz_resume and "first-run wizard" in wiz_resume,
           "skip + q saved step 2/5, second run resumed")
    record("console_wizard_complete",
           "[WIZARD] complete" in wiz_out and "admin password updated" in wiz_out
           and "timezone set to Asia/Dhaka" in wiz_out
           and "Spid3rWeb: configured" in wiz_out
           and "Remote tunnel: off" in wiz_out,
           "password + timezone + Spid3rWeb opt-in + tunnel off")
    record("console_wizard_state",
           all(k in wiz_state for k in ("wizard_completed=1", "password_done=1",
                                        "timezone=Asia/Dhaka", "timezone_done=1",
                                        "spid3rweb_done=1", "tunnel=0"))
           and "Asia/Dhaka" in wiz_tz and "offset_min=360" in wiz_tz,
           "onboarding.conf + /etc/yamos/timezone persisted")
    record("console_wizard_new_password_login",
           "Login ok: admin@inst-node (admin)" in wiz_login,
           next((l.strip() for l in wiz_login.splitlines() if "Login ok" in l),
                wiz_login[-160:]))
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
            boot_c, c_full = wait_boot_installed(q, 300.0)
    except Exception as exc:  # pragma: no cover - environment dependent
        c_full = f"qemu error: {exc}"
    record("uefi_installed_disk_boots",
           boot_c and "YamOS v1.1.0" in c_full and "inst-node" in c_full,
           f"boot={boot_c}" if boot_c else f"boot={boot_c} detail={c_full[:120]!r}")

    # ================= D: TUI install on a second fresh disk =================
    make_blank_disk(target2, 192)
    sock = f"/tmp/yamos_inst_d_{os.getpid()}.sock"
    log_d = os.path.join(bdir, "installer_tui.log")
    tui_out = ""
    tui_raw = ""
    tui_boot = False
    tui_live_err = False
    tui_back_ok = False
    tui_tab_ok = False
    tui_review = ""
    tui_legible = False
    tui_frame_detail = ""
    with SerialVM(qemu_args_iso(args.iso, target2, None, sock), sock, log_d) as q:
        tui_boot = q.wait_boot(120.0)
        if tui_boot:
            since = len(q.snapshot())
            q.sock.sendall(b"/bin/yaminstall --tui\r")
            wait_new(q, "Step 1/6 - Disk", 30.0, since)
            wait_new(q, "Space toggle", 10.0, since)
            tui_screen = q.snapshot()[since:]
            # Step 1/6 Disk: default writable disk; Down -> Continue, Enter
            send_keys(q, "\x1b[B\r")
            wait_new(q, "Step 2/6 - Network", 10.0, since)
            # Step 2/6 Network: default dhcp; Down x4 -> Continue, Enter
            send_keys(q, "\x1b[B" * 4 + "\r")
            wait_new(q, "Step 3/6 - Admin", 10.0, since)
            # Step 3/6 Admin: hostname -> "tui-node", passwords -> TuiPass-2026
            send_keys(q, "\x7f" * 5)
            send_keys(q, "tui-node")
            send_keys(q, "\x1b[B\x1b[B")          # Admin user -> Admin password
            send_keys(q, "TuiPass-2026")
            send_keys(q, "\x1b[B")                 # Confirm password
            send_keys(q, "TuiPass-2026")
            send_keys(q, "\x1b[B\r")               # Continue -> Options
            tui_opts = wait_new(q, "Step 4/6 - Options", 15.0, since)
            # Live validation: encryption defaults ON, empty passphrase is an error
            wait_new(q, "Volume passphrase must be at least 8 characters", 10.0, since)
            tui_live_err = "Volume passphrase must be at least 8 characters" in q.snapshot()[since:]
            # Options fields: Encrypt(0) Volpass(1) Volpass2(2) Web(3) DB(4) Ops(5)
            #                 Spid3rWeb(6) Tunnel(7) Continue(8)
            send_keys(q, "\x1b[B")                 # -> Volpass
            send_keys(q, "Vol-Secret-2026")
            send_keys(q, "\x1b[B")                 # -> Volpass2
            send_keys(q, "Vol-Secret-2026")
            send_keys(q, "\x1b[B")                 # -> Web
            send_keys(q, "\r")                     # toggle web profile on
            # Esc (bare) -> back to Admin; Tab -> forward to Options (keyboard-only path)
            since_back = len(q.snapshot())
            q.sock.sendall(b"\x1b")
            time.sleep(0.5)
            tui_back_ok = "Step 3/6 - Admin" in wait_new(q, "Step 3/6 - Admin", 5.0, since_back)
            since_tab = len(q.snapshot())
            q.sock.sendall(b"\t")
            tui_tab_ok = "Step 4/6 - Options" in wait_new(q, "Step 4/6 - Options", 5.0, since_tab)
            # Options again from field 0: Down x8 -> Continue, Enter -> Review
            send_keys(q, "\x1b[B" * 8 + "\r")
            wait_new(q, "Step 5/6 - Review", 10.0, since_tab)
            wait_new(q, "off (default)", 10.0, since_tab)
            tui_review = q.snapshot()[since_tab:]
            # Review: cursor on "Install now"; Enter runs the install
            q.sock.sendall(b"\r")
            tui_out = wait_new(q, "INSTALL PASS", 420.0, since)
            with q._lock:
                tui_raw = q.text
            if "INSTALL PASS" not in tui_out:
                tui_out += q.snapshot()
            # 80x24 legibility: every rendered TUI frame is <= 80 cols and <= 24 lines.
            # Other kernel/service log lines can interleave on the serial mirror, so
            # only TUI-structural lines are measured (header, rail, steps, fields,
            # hints, validation/status lines).
            with open(os.path.join(bdir, "installer_tui_raw.log"), "w", encoding="utf-8") as f:
                f.write(tui_raw)
            # Only complete TUI-grammar lines are measured: concurrent kernel log
            # output can interleave inside a frame on the serial mirror, and those
            # foreign lines must not be mistaken for TUI content.
            tui_pure = [
                re.compile(r"^\+-{70}\+$"),
                re.compile(r"^\|  .{68}\|$"),
                re.compile(r"^\s*(?:\[[1-6] (?:Disk|Network|Admin|Options|Review|Install)\](?: > )?){6}$"),
                re.compile(r"^  Step [1-5]/6 - (?:Disk|Network|Admin|Options|Review)"
                           r"(?: \(nothing is written until you confirm\))?$"),
                re.compile(r"^  -{70}$"),
                re.compile(r"^  Up/Down field  Left/Right change  Enter select/next  Tab next step$"),
                re.compile(r"^  Esc back  Space toggle  Type to edit  \(fits 80x24, no mouse needed\)$"),
                re.compile(r"^  OK  This step is valid\.$"),
                re.compile(r"^  ! [ -~]{1,76}$"),
                re.compile(r"^>   [A-Za-z][ -~]{0,66}$"),
                re.compile(r"^    [A-Za-z][ -~]{0,66}$"),
            ]
            frames = tui_raw.split("\x1b[2J\x1b[H")
            max_w = 0
            max_h = 0
            bad_frames = 0
            for fr in frames:
                if "First-run installer" not in fr or "Step " not in fr:
                    continue
                clean = strip_ansi(fr).replace("\r", "")
                lines = [ln for ln in clean.split("\n") if ln.strip()]
                tui_lines = []
                for ln in lines:
                    if ln.startswith("[TUI]") or ln.startswith("[INSTALL]") or ln.startswith("PLAN "):
                        break
                    if any(rx.match(ln) for rx in tui_pure):
                        tui_lines.append(ln)
                if not tui_lines:
                    continue
                w = max(len(ln) for ln in tui_lines)
                h = len(tui_lines)
                max_w = max(max_w, w)
                max_h = max(max_h, h)
                if w > 80 or h > 24:
                    bad_frames += 1
            tui_legible = bad_frames == 0 and max_w <= 80 and max_h <= 24 and max_h > 0
            tui_frame_detail = f"max_w={max_w} max_h={max_h} bad={bad_frames}"
    record("tui_installer_renders",
           tui_boot and all(k in tui_screen for k in (
               "First-run installer", "[1 Disk]", "[2 Network]", "[3 Admin]",
               "[4 Options]", "[5 Review]", "[6 Install]", "Step 1/6 - Disk",
               "Up/Down field", "Esc back", "Space toggle")),
           f"boot={tui_boot} branded header + 6-step rail")
    record("tui_live_validation",
           tui_live_err and "Step 4/6 - Options" in tui_opts,
           "empty passphrase with default-on encryption shows readable error")
    record("tui_keyboard_back_tab", tui_back_ok and tui_tab_ok,
           f"esc_back={tui_back_ok} tab_forward={tui_tab_ok}")
    record("tui_review_defaults_safe",
           all(k in tui_review for k in ("tui-node", "base,web",
                                         "yes (ChaCha20-Poly1305)",
                                         "install (default on)", "off (default)")),
           "review shows encryption yes, Spid3rWeb on, tunnel off")
    record("tui_80x24_legible", tui_legible, tui_frame_detail)
    record("tui_install_pass",
           "INSTALL PASS" in tui_out and "hostname=tui-node" in tui_out
           and "profiles=base,web" in tui_out and "encrypt=yes" in tui_out
           and "spid3rweb=yes" in tui_out and "remote_tunnel=no" in tui_out,
           next((l.strip() for l in tui_out.splitlines() if "INSTALL PASS" in l),
                tui_out[-200:]))

    sock = f"/tmp/yamos_inst_d2_{os.getpid()}.sock"
    log_d2 = os.path.join(bdir, "installer_boot_tui.log")
    boot_d2 = False
    d2_full = ""
    d2_conf = ""
    d2_unlock = False
    with SerialVM(qemu_args_installed(target2, sock, uefi=False), sock, log_d2) as q:
        # Default-on encryption: the boot-time unlock prompt must appear and accept
        # the passphrase chosen in the TUI before the system continues.
        prompt = wait_text(q, "enter passphrase:", 90.0, 0)
        if "enter passphrase:" in prompt:
            q.sock.sendall(b"Vol-Secret-2026\r")
        boot_d2, d2_full = wait_boot_installed(q, 150.0)
        d2_unlock = "encrypted volume on vd0 unlocked" in d2_full
        if boot_d2:
            d2_conf = q.run_cmd("cat /etc/yamos/install.conf", wait_marker="boot_uefi=",
                                timeout_s=20.0)
    record("tui_installed_disk_boots_encrypted",
           boot_d2 and d2_unlock and "tui-node" in d2_full
           and "hostname=tui-node" in d2_conf and "profiles=base,web" in d2_conf
           and "encrypt=yes" in d2_conf and "spid3rweb=yes" in d2_conf
           and "remote_tunnel=no" in d2_conf,
           f"boot={boot_d2} unlock={d2_unlock} conf={len(d2_conf)}b")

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
