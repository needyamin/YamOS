#!/usr/bin/env python3
"""YamOS Phase 1 — RAS (MCE/EDAC/AER), IPMI KCS, Redfish BMC & Watchdog probe (`make verify-ras`).

Boots QEMU (q35, -cpu max) with:
  - -device ipmi-bmc-sim,id=bmc0 -device isa-ipmi-kcs,bmc=bmc0
  - -device i6300esb -watchdog-action reset
  - -device pcie-root-port,id=rp0,slot=1
  - -monitor unix:... (for live MCE injection)
  - host mock TLS 1.3 Redfish HTTPS server on 127.0.0.1:<port> (guest reaches 10.0.2.2:<port>)
"""
from __future__ import annotations

import argparse
import codecs
import http.server
import json
import os
import re
import select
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
from scripts.lib.test_report import write_reports  # noqa: E402

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class RedfishHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "@odata.id": "/redfish/v1/Systems/1",
            "Id": "1",
            "PowerState": "On",
            "Status": {"State": "Enabled", "Health": "OK"},
            "Model": "YamOS-Mock-BMC-Server",
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def gen_self_signed(cert_path: str, key_path: str) -> None:
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key_path, "-out", cert_path, "-days", "2",
        "-subj", "/CN=10.0.2.2",
        "-addext", "subjectAltName=IP:10.0.2.2,DNS:localhost",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def mon_cmd(mon_sock: str, cmd: str, timeout_s: float = 5.0) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    s.connect(mon_sock)
    try:
        try:
            s.recv(4096)
        except OSError:
            pass
        s.sendall((cmd + "\n").encode())
        time.sleep(0.25)
        try:
            return s.recv(8192).decode("utf-8", "replace")
        except OSError:
            return ""
    finally:
        s.close()


class QemuMonVM:
    def __init__(self, args: list[str], ser_sock: str):
        self.args = args
        self.ser_sock = ser_sock
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""

    def __enter__(self):
        if os.path.exists(self.ser_sock):
            os.unlink(self.ser_sock)
        self.proc = subprocess.Popen(self.args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 20.0
        while not os.path.exists(self.ser_sock):
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err}")
            if time.monotonic() > deadline:
                raise TimeoutError("serial socket did not appear")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.ser_sock)
        self.sock.setblocking(False)
        return self

    def __exit__(self, *exc):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if os.path.exists(self.ser_sock):
            try:
                os.unlink(self.ser_sock)
            except OSError:
                pass

    def pump(self, timeout_s: float = 0.05) -> str:
        if not self.sock:
            return ""
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r:
            return ""
        try:
            b = self.sock.recv(65536)
        except OSError:
            return ""
        if not b:
            return ""
        t = self.dec.decode(b)
        self.text += t
        return t

    def wait_for(self, marker: str, start_idx: int = 0, timeout_s: float = 90.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump(0.1)
            if marker in strip_ansi(self.text[start_idx:]):
                return True
            if self.proc and self.proc.poll() is not None:
                return False
        return False

    def wait_boot(self, start_idx: int = 0, timeout_s: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        seen_at: float | None = None
        while time.monotonic() < deadline:
            if self.pump(0.1):
                last_rx = time.monotonic()
            clean = strip_ansi(self.text[start_idx:])
            if "System ready -" in clean and ("yam@kernel" in clean or "[INIT] Clock probe PASS" in clean):
                if seen_at is None:
                    seen_at = time.monotonic()
                if (time.monotonic() - last_rx) >= 0.8 or (time.monotonic() - seen_at) >= 3.0:
                    return True
            if self.proc and self.proc.poll() is not None:
                return False
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 30.0) -> str:
        idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_at: float | None = None
        if not wait_marker:
            saw_at = time.monotonic()
        while time.monotonic() < deadline:
            if self.pump(0.1):
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[idx:])
            if wait_marker and saw_at is None and wait_marker in chunk:
                saw_at = time.monotonic()
            if saw_at is not None and (
                (time.monotonic() - last_rx) >= 0.5 or (time.monotonic() - saw_at) >= 2.0
            ):
                return chunk
        return strip_ansi(self.text[idx:])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    args = ap.parse_args()

    t0 = time.monotonic()
    checks = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"name": name, "passed": bool(passed), "detail": detail})
        print(f"[RAS-GATE] {'PASS' if passed else 'FAIL'} {name}: {detail}", flush=True)

    with tempfile.TemporaryDirectory() as td:
        disk_copy = os.path.join(td, "ras.disk")
        shutil.copyfile(args.disk, disk_copy)
        cert = os.path.join(td, "bmc.crt")
        key = os.path.join(td, "bmc.key")
        gen_self_signed(cert, key)
        # Copy CA cert into guest FAT32 disk at /etc/yamos/bmc-ca.crt
        subprocess.run(["mmd", "-i", disk_copy, "::/etc"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["mmd", "-i", disk_copy, "::/etc/yamos"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["mcopy", "-o", "-i", disk_copy, cert, "::/etc/yamos/bmc-ca.crt"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Start host TLS Redfish mock server
        httpd = http.server.HTTPServer(("127.0.0.1", 0), RedfishHandler)
        rf_port = httpd.server_address[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        srv_thread.start()

        ser_sock = os.path.join(td, "ser.sock")
        mon_sock = os.path.join(td, "mon.sock")
        qemu_args = [
            "qemu-system-x86_64", "-machine", "q35", "-cpu", "max",
            "-cdrom", args.iso,
            "-drive", f"file={disk_copy},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-device", "pcie-root-port,id=rp0,slot=1",
            "-device", "ipmi-bmc-sim,id=bmc0",
            "-device", "isa-ipmi-kcs,bmc=bmc0",
            "-device", "i6300esb", "-watchdog-action", "reset",
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0",
            "-m", "512M", "-smp", "2", "-boot", "d", "-display", "none",
            "-serial", f"unix:{ser_sock},server=on,wait=off",
            "-monitor", f"unix:{mon_sock},server=on,wait=off",
            "-no-shutdown",
        ]

        try:
            with QemuMonVM(qemu_args, ser_sock) as vm:
                booted = vm.wait_boot(timeout_s=120.0)
                boot_log = strip_ansi(vm.text)
                if not booted:
                    print(f"[RAS-GATE] DEBUG len={len(boot_log)} ready={'System ready -' in boot_log} "
                          f"prompt={'yam@kernel' in boot_log} panic={'PANIC' in boot_log}", flush=True)
                    print("[RAS-GATE] DEBUG TAIL:\n" + "\n".join(boot_log.splitlines()[-25:]), flush=True)
                record("boot_ok", booted, "initial boot")
                record("ras_init_and_ucode",
                       "[RAS] MCE/MCA initialized:" in boot_log and "[UCODE] parser self-test: PASS" in boot_log,
                       next((l for l in boot_log.splitlines() if "[RAS] MCE/MCA" in l), "missing"))
                record("ipmi_kcs_ready",
                       "[IPMI] KCS ready" in boot_log,
                       next((l for l in boot_log.splitlines() if "[IPMI]" in l), "missing"))
                record("wdt_i6300esb_ready",
                       "[WDT] i6300esb ready" in boot_log,
                       next((l for l in boot_log.splitlines() if "[WDT]" in l), "missing"))

                if booted:
                    bmc_out = vm.run_cmd("cat /proc/bmc", wait_marker="present=", timeout_s=15.0)
                    record("proc_bmc", "present=1" in bmc_out and "self_test=" in bmc_out,
                           next((l.strip() for l in bmc_out.splitlines() if "present=" in l), "missing"))

                    cpu_out = vm.run_cmd("cat /proc/cpuinfo", wait_marker="microcode", timeout_s=15.0)
                    record("proc_cpuinfo_microcode", "microcode" in cpu_out and "mce" in cpu_out,
                           next((l.strip() for l in cpu_out.splitlines() if "microcode" in l), "missing"))

                    th_out = vm.run_cmd("cat /proc/thermal", wait_marker="zones=", timeout_s=15.0)
                    th_ok = ("zones=" in th_out) or ("zone=" in th_out) or ("fan=" in th_out)
                    record("proc_thermal", th_ok, th_out.strip().splitlines()[-1][:80] if th_out.strip() else "empty")

                    # Live Redfish TLS GET from guest -> host mock BMC
                    rf_out = vm.run_cmd(
                        f"run /bin/yam-bmc redfish 10.0.2.2 {rf_port} --ca /etc/yamos/bmc-ca.crt",
                        wait_marker="YAM_BMC_REDFISH ", timeout_s=25.0
                    )
                    record("redfish_tls_client",
                           "YAM_BMC_REDFISH PASS" in rf_out and "YamOS-Mock-BMC-Server" in rf_out,
                           next((l.strip() for l in rf_out.splitlines() if "YAM_BMC_REDFISH" in l), "missing")[:120])

                    # Live syscall ECC/UE injection -> bad-page offlining
                    inj_out = vm.run_cmd("run /bin/yam-bmc ras-inject ue", wait_marker="YAM_RAS_INJECT ", timeout_s=15.0)
                    # Live QEMU monitor recoverable MCE injection (vector 18 #MC)
                    _ = mon_cmd(mon_sock, "mce 0 0 0xbd00000000000150 0x5 0x0000000002000000 0x0")
                    time.sleep(0.5)
                    ras_out = vm.run_cmd("cat /proc/ras", wait_marker="pages_offlined=", timeout_s=15.0)
                    m_tot = re.search(r"mce_total=(\d+)", ras_out)
                    m_off = re.search(r"pages_offlined=(\d+)", ras_out)
                    tot_v = int(m_tot.group(1)) if m_tot else 0
                    off_v = int(m_off.group(1)) if m_off else 0
                    no_panic = "YAMKERNEL PANIC" not in strip_ansi(vm.text)
                    record("ras_mce_and_page_offline",
                           tot_v >= 1 and off_v >= 1 and no_panic,
                           f"mce_total={tot_v} pages_offlined={off_v} no_panic={no_panic} inj={inj_out.strip()[-60:]}")

                    # Live i6300esb hardware watchdog arm + pet + stop-pet reset
                    arm_out = vm.run_cmd("run /bin/yam-bmc wdt arm 4", wait_marker="YAM_WDT_ARM ", timeout_s=15.0)
                    pet_ok = True
                    for _ in range(3):
                        time.sleep(1.5)
                        po = vm.run_cmd("run /bin/yam-bmc wdt pet", wait_marker="YAM_WDT_PET ", timeout_s=10.0)
                        if "YAM_WDT_PET PASS" not in po:
                            pet_ok = False
                    # Stop petting and wait for hardware reset to re-enter boot banner
                    reset_idx = len(vm.text)
                    rebooted = vm.wait_for("Console: VTTY 0 mirrored to COM1", start_idx=reset_idx, timeout_s=45.0)
                    record("wdt_arm_pet_and_hw_reset",
                           "YAM_WDT_ARM PASS" in arm_out and pet_ok and rebooted,
                           f"arm={'PASS' in arm_out} pet_ok={pet_ok} hw_reset_reboot={rebooted} out={arm_out.strip()[-80:]}")
        finally:
            httpd.shutdown()

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-ras", checks, dt, os.path.join(REPO, "build"))
    passed = len(checks) - fails
    print(f"[RAS-GATE] RESULT: {'PASS' if fails == 0 else 'FAIL'} {passed}/{len(checks)} in {dt:.1f}s", flush=True)
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
