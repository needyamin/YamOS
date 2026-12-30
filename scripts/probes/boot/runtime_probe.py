#!/usr/bin/env python3
"""End-to-end Phase 0 runtime verification probes for YamOS:
  1. vfs_dedup:       ls /, /mnt, /etc, /etc/yamos, /usr have strictly unique entries.
  2. rename_persist:  64 KiB cross-dir rename persists intact across ACPI S5 power cycle.
  3. clock_drift:     clock_gettime() monotonic ns + wall-clock drift ppm check.
  4. panic_backtrace: deliberate #PF prints symbolicated ELF backtrace over COM1.
"""
import argparse
import codecs
import os
import re
import select
import shutil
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
    def __init__(self, iso: str, disk: str, sock_path: str, allow_shutdown: bool = False):
        self.iso = iso
        self.disk = disk
        self.sock_path = sock_path
        self.allow_shutdown = allow_shutdown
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
            "-serial", f"unix:{self.sock_path},server=on,wait=off",
            "-display", "none",
            "-m", "256M",
            "-smp", "2",
            "-boot", "d",
        ]
        if not self.allow_shutdown:
            qemu.extend(["-no-reboot", "-no-shutdown"])
        self.proc = subprocess.Popen(qemu, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10.0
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
        except BlockingIOError:
            return ""
        if not chunk:
            return ""
        decoded = self.dec.decode(chunk)
        self.text += decoded
        return decoded

    def wait_boot(self, timeout_s: float = 90.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "Clock probe PASS" in clean and
                (time.monotonic() - last_rx) >= 1.0):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 15.0) -> str:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            got = self.pump_once(0.05)
            if got:
                last_rx = time.monotonic()
            seg = strip_ansi(self.text[start_idx:])
            if wait_marker:
                if wait_marker in seg and (time.monotonic() - last_rx) >= 0.4:
                    return seg
            else:
                tail = seg.rstrip()
                if tail.endswith("%") and (time.monotonic() - last_rx) >= 0.4:
                    return seg
        return strip_ansi(self.text[start_idx:])


def check_vfs_dedup(iso: str, disk: str) -> tuple[bool, str]:
    targets = {
        "/": ["bin", "dev", "etc", "home", "mnt", "opt", "proc", "tmp", "usr", "var"],
        "/mnt": ["vd0"],
        "/etc": ["passwd", "fstab", "hostname", "motd", "yamos"],
        "/etc/yamos": ["server.crt", "server.key", "hostname", "passwd"],
        "/usr": ["local"],
    }
    with QemuSession(iso, disk, "/tmp/yamos-p0-vfs.sock") as qs:
        if not qs.wait_boot():
            return False, "boot timeout waiting for shell"
        for path, expected in targets.items():
            seg = qs.run_cmd(f"ls {path}", timeout_s=10.0)
            names = []
            for line in seg.splitlines():
                m = re.match(r"^\s*\[[df]\]\s+(\S+)\s+\d+\s*$", line)
                if m:
                    names.append(m.group(1))
            if not names:
                return False, f"ls {path} returned no entries: {seg!r}"
            if len(names) != len(set(names)):
                return False, f"ls {path} has duplicate entries: {names}"
            for req in expected:
                if req not in names:
                    return False, f"ls {path} missing {req!r}; got {names}"
        clean = strip_ansi(qs.text)
        for bad in ("PANIC", "Kernel EXCEPTION", "[ FAIL ]"):
            if bad in clean:
                return False, f"unexpected {bad} in log"
    return True, f"verified unique entries across {list(targets.keys())}"


def check_rename_persist(iso: str, disk: str) -> tuple[bool, str]:
    persist_disk = os.path.join(REPO, "build/p0-persist.disk")
    shutil.copy2(disk, persist_disk)

    with QemuSession(iso, persist_disk, "/tmp/yamos-p0-ren1.sock", allow_shutdown=True) as qs:
        if not qs.wait_boot():
            return False, "boot #1 timeout"
        seg = qs.run_cmd("/bin/rename-test --persist-write",
                         wait_marker="[RENAME_TEST] PERSIST_WRITE PASS",
                         timeout_s=20.0)
        if "[RENAME_TEST] PERSIST_WRITE PASS" not in seg:
            return False, f"persist-write failed: {seg!r}"
        qs.sock.sendall(b"shutdown\r")
        off_deadline = time.monotonic() + 30.0
        while time.monotonic() < off_deadline:
            if qs.proc.poll() is not None:
                break
            qs.pump_once(0.1)
        if qs.proc.poll() is None:
            return False, "QEMU did not exit after ACPI S5 shutdown"

    with QemuSession(iso, persist_disk, "/tmp/yamos-p0-ren2.sock") as qs:
        if not qs.wait_boot():
            return False, "boot #2 timeout"
        seg = qs.run_cmd("/bin/rename-test --persist-verify",
                         wait_marker="[RENAME_TEST] PERSIST_VERIFY PASS",
                         timeout_s=20.0)
        if "[RENAME_TEST] PERSIST_VERIFY PASS" not in seg:
            return False, f"persist-verify failed: {seg!r}"
        clean = strip_ansi(qs.text)
        for bad in ("PANIC", "Kernel EXCEPTION", "[ FAIL ]"):
            if bad in clean:
                return False, f"unexpected {bad} in boot #2"
    return True, "64 KiB cross-dir rename survived ACPI S5 power cycle with 0 orphans"


def check_clock_drift(iso: str, disk: str, drift_seconds: int) -> tuple[bool, str]:
    max_ppm = 50.0 if drift_seconds >= 60 else 2000.0
    with QemuSession(iso, disk, "/tmp/yamos-p0-clk.sock") as qs:
        if not qs.wait_boot():
            return False, "boot timeout"

        start_idx = len(qs.text)
        qs.sock.sendall(f"/bin/clock-test --drift {drift_seconds}\r".encode())

        t_host_start = None
        t_host_end = None
        m_start = None
        m_end = None
        deadline = time.monotonic() + drift_seconds + 30.0

        while time.monotonic() < deadline:
            got = qs.pump_once(0.01)
            now_ns = time.monotonic_ns()
            if not got:
                continue
            seg = strip_ansi(qs.text[start_idx:])
            if m_start is None:
                ms = re.search(r"CLOCK_MARK_START\s+(\d+)\s+(\d+)", seg)
                if ms:
                    t_host_start = now_ns
                    m_start = (int(ms.group(1)), int(ms.group(2)))
            if m_end is None:
                me = re.search(r"CLOCK_MARK_END\s+(\d+)\s+(\d+)", seg)
                if me:
                    t_host_end = now_ns
                    m_end = (int(me.group(1)), int(me.group(2)))
            if m_end is not None and "[CLOCK_TEST] DRIFT_PASS" in seg:
                break

        if m_start is None or m_end is None:
            return False, f"missing clock markers: {strip_ansi(qs.text[start_idx:])!r}"

        guest_mono_ns = m_end[0] - m_start[0]
        guest_real_ns = m_end[1] - m_start[1]
        host_ns = t_host_end - t_host_start
        if guest_mono_ns <= 0 or guest_real_ns <= 0 or host_ns <= 0:
            return False, f"non-positive delta: guest={guest_mono_ns} host={host_ns}"

        ppm = abs(guest_mono_ns - host_ns) * 1e6 / float(host_ns)
        detail = (f"window={drift_seconds}s guest_mono_ms={guest_mono_ns/1e6:.3f} "
                  f"host_ms={host_ns/1e6:.3f} drift_ppm={ppm:.2f} (limit={max_ppm})")
        if ppm > max_ppm:
            return False, f"clock drift exceeded: {detail}"
        return True, detail


def check_panic_backtrace(iso: str, disk: str) -> tuple[bool, str]:
    with QemuSession(iso, disk, "/tmp/yamos-p0-pf.sock") as qs:
        if not qs.wait_boot():
            return False, "boot timeout"
        start_idx = len(qs.text)
        qs.sock.sendall(b"fault-test\r")
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            qs.pump_once(0.05)
            seg = strip_ansi(qs.text[start_idx:])
            if "System halted." in seg:
                break
        seg = strip_ansi(qs.text[start_idx:])
        has_pf = "Page Fault (#14)" in seg
        has_bt = "Backtrace:" in seg
        has_sym = "<yamos_deliberate_pf_test+0x" in seg
        frames = re.findall(r"#\s*\d+\s+0x[0-9a-fA-F]+\s+<[^>]+>", seg)
        if not (has_pf and has_bt and has_sym and len(frames) >= 2):
            return False, f"incomplete backtrace (pf={has_pf} bt={has_bt} sym={has_sym} frames={len(frames)}): {seg!r}"
        return True, f"captured {len(frames)} symbolicated frames ({frames[0].strip()})"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--drift-seconds", type=int, default=2)
    ap.add_argument("--only", choices=["all", "vfs", "rename", "drift", "panic"], default="all")
    args = ap.parse_args()

    t0 = time.monotonic()
    checks = []
    all_ok = True

    suite_items = []
    if args.only in ("all", "vfs"):
        suite_items.append(("p0_vfs_dedup", lambda: check_vfs_dedup(args.iso, args.disk)))
    if args.only in ("all", "rename"):
        suite_items.append(("p0_rename_persist", lambda: check_rename_persist(args.iso, args.disk)))
    if args.only in ("all", "drift"):
        suite_items.append(("p0_clock_drift", lambda: check_clock_drift(args.iso, args.disk, args.drift_seconds)))
    if args.only in ("all", "panic"):
        suite_items.append(("p0_panic_backtrace", lambda: check_panic_backtrace(args.iso, args.disk)))

    for name, fn in suite_items:
        st = time.monotonic()
        ok, detail = fn()
        dt = time.monotonic() - st
        checks.append({
            "name": name,
            "passed": ok,
            "detail": detail,
            "duration_s": round(dt, 3),
        })
        tag = "PASS" if ok else "FAIL"
        print(f"[P0-PROBE] {name}: {tag} ({detail})")
        if not ok:
            all_ok = False

    write_reports("verify-p0", checks, time.monotonic() - t0, os.path.join(REPO, "build"))
    if not all_ok:
        print("[P0-PROBE] FAILED")
        return 1
    print("[P0-PROBE] PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
