#!/usr/bin/env python3
"""End-to-end verification probes for YamOS:
  1. smp4_dyn_fd_proc:   -smp 4 runs /bin/dyn-test, /bin/test-fd, /bin/test-proc
  2. smp8_smp_tlb_gate:  -smp 8 runs /bin/test-smp, /bin/test-tlb, /bin/test-sched-stress 20 1000
  3. smp16_scale_gate:   -smp 16 runs /bin/test-smp 2048, /bin/test-sched-stress 20 1000
"""
import argparse
import codecs
import os
import re
import select
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
from scripts.lib.test_report import write_reports

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class QemuSession:
    def __init__(self, iso: str, disk: str, sock_path: str, smp: int, mem: str = "512M"):
        self.iso = iso
        self.disk = disk
        self.sock_path = sock_path
        self.smp = smp
        self.mem = mem
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")("replace")
        self.text = ""

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        qemu = [
            "qemu-system-x86_64",
            "-cdrom", self.iso,
            "-drive", f"file={self.disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-snapshot",
            "-serial", f"unix:{self.sock_path},server=on,wait=off",
            "-display", "none",
            "-m", self.mem,
            "-smp", str(self.smp),
            "-boot", "d",
            "-no-reboot",
            "-no-shutdown",
        ]
        self.proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 15.0
        while not os.path.exists(self.sock_path) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if self.sock:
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
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    def pump_once(self, timeout_s: float = 0.05) -> str:
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r:
            return ""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, ConnectionResetError, BrokenPipeError, OSError):
            return ""
        if not chunk:
            return ""
        decoded = self.dec.decode(chunk)
        self.text += decoded
        return decoded

    def wait_boot(self, timeout_s: float = 90.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        cpu_banner = f"{self.smp}/{self.smp} CPU(s) online"
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            for bad in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]"):
                if bad in clean:
                    return False
            if ("for commands." in clean and
                "Clock probe PASS" in clean and
                "YAMSTACKD READY" in clean and
                cpu_banner in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str, fail_marker: str, timeout_s: float) -> tuple[bool, str]:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            got = self.pump_once(0.08)
            if got:
                last_rx = time.monotonic()
            clean_all = strip_ansi(self.text)
            for bad in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]"):
                if bad in clean_all:
                    return False, f"kernel fault ({bad}) during {cmd}:\n{clean_all[-1200:]}"
            seg = strip_ansi(self.text[start_idx:])
            if fail_marker and fail_marker in seg:
                return False, f"{cmd} reported failure:\n{seg.strip()}"
            if wait_marker in seg and (time.monotonic() - last_rx) >= 0.4:
                return True, seg.strip()
        seg = strip_ansi(self.text[start_idx:])
        return False, f"{cmd} timed out after {timeout_s}s; output:\n{seg[-1000:]}"


def run_smp_battery(iso: str, disk: str, smp: int, commands: list[tuple[str, str, str, float]]) -> tuple[bool, str]:
    sock_path = f"/tmp/yamos-smp{smp}.sock"
    with QemuSession(iso, disk, sock_path, smp=smp, mem="512M") as qs:
        if not qs.wait_boot(timeout_s=100.0):
            tail = strip_ansi(qs.text)[-1200:]
            return False, f"boot failed/timeout on -smp {smp}:\n{tail}"
        summaries = []
        for cmd, ok_mark, fail_mark, timeout_s in commands:
            t0 = time.monotonic()
            ok, detail = qs.run_cmd(cmd, ok_mark, fail_mark, timeout_s)
            dt = time.monotonic() - t0
            if not ok:
                return False, detail
            line = next((l.strip() for l in detail.splitlines() if ok_mark in l), ok_mark)
            summaries.append(f"{line} ({dt:.1f}s)")
        return True, " | ".join(summaries)


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS SMP and process verification probes")
    ap.add_argument("--iso", default=os.path.join(REPO, "build", "yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build", "yamos-fat32.disk"))
    ap.add_argument("--only", choices=("all", "smp4", "smp8", "smp16"), default="all")
    args = ap.parse_args()

    suites = {
        "smp4": (4, [
            ("/bin/dyn-test", "DYN_TEST PASS", "DYN_TEST FAIL", 30.0),
            ("/bin/test-fd", "P1_FD_TEST PASS", "P1_FD_TEST FAIL", 120.0),
            ("/bin/test-proc", "P1_PROC_TEST PASS", "P1_PROC_TEST FAIL", 45.0),
        ]),
        "smp8": (8, [
            ("/bin/test-smp 128", "P1_SMP_TEST PASS", "P1_SMP_TEST FAIL", 60.0),
            ("/bin/test-tlb 100000", "P1_TLB_TEST PASS", "P1_TLB_TEST FAIL", 120.0),
            ("/bin/test-sched-stress 20 1000", "P1_GATE_TORTURE PASS", "P1_GATE_TORTURE FAIL", 240.0),
        ]),
        "smp16": (16, [
            ("/bin/test-smp 2048", "P1_SMP_TEST PASS", "P1_SMP_TEST FAIL", 150.0),
            ("/bin/test-sched-stress 20 1000", "P1_GATE_TORTURE PASS", "P1_GATE_TORTURE FAIL", 300.0),
        ]),
    }

    selected = list(suites.keys()) if args.only == "all" else [args.only]
    results = []
    all_ok = True
    suite_t0 = time.monotonic()
    for name in selected:
        smp, cmds = suites[name]
        print(f"[P1] Running {name} (-smp {smp})...", flush=True)
        t0 = time.monotonic()
        ok, detail = run_smp_battery(args.iso, args.disk, smp, cmds)
        dt = time.monotonic() - t0
        results.append({
            "name": name,
            "passed": ok,
            "duration_s": round(dt, 2),
            "detail": detail,
        })
        status = "PASS" if ok else "FAIL"
        print(f"[P1] {name}: {status} ({dt:.1f}s) - {detail}", flush=True)
        if not ok:
            all_ok = False

    write_reports(
        "verify-smp",
        results,
        time.monotonic() - suite_t0,
        os.path.join(REPO, "build"),
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
