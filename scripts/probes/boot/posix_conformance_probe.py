#!/usr/bin/env python3
"""YamOS Phase 6 Exit Gate — POSIX & Linux Compatibility Conformance probe.

Boots the YamOS ISO in QEMU and runs `/bin/posix-conformance`, a dynamic PIE
linked against `/lib/libc.so` + `/lib/ld-yamos.so` that exercises:

  1. pty_job_control : /dev/ptmx + /dev/pts/N, termios canonical/raw,
                       TIOCGWINSZ/TIOCSWINSZ, Ctrl-C (SIGINT), Ctrl-Z (SIGTSTP),
                       SIGCONT/SIGKILL via pidfd
  2. inotify_epoll   : inotify_init1/add_watch/rm_watch + epoll delivery of
                       CREATE/MODIFY/CLOSE_WRITE/MOVED_FROM/MOVED_TO/DELETE/IGNORED
  3. pidfd_spawn     : posix_spawnp addopen redirection, addchdir_np,
                       SETPGROUP attr, pidfd_open/getpid/send_signal
  4. dlopen_cycle    : dlopen/dlsym/dlclose/reload of /lib/libyamplug.so
  5. system_popen    : system(), system("... > file"), popen()/pclose()
  6. linux_abi       : curated static Linux x86_64 ELF smoke tests
  7. leak_check      : /proc/kstats task/pipe counters balanced

Emits build/report-posix_probe.json (+ .xml) and a `[POSIX-GATE] RESULT:` marker.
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

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.lib.test_report import write_reports

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class QemuSession:
    def __init__(self, iso: str, disk: str, sock_path: str, smp: int = 4,
                 mem: str = "1024M", enable_net: bool = False):
        self.iso = iso
        self.disk = disk
        self.sock_path = sock_path
        self.smp = smp
        self.mem = mem
        self.enable_net = enable_net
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
            "-cpu", "Haswell",
            "-boot", "d",
            "-no-reboot",
            "-no-shutdown",
        ]
        if self.enable_net:
            qemu.extend(["-netdev", "user,id=net0", "-device", "e1000,netdev=net0"])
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
        except OSError:
            return ""
        if not chunk:
            return ""
        decoded = self.dec.decode(chunk)
        self.text += decoded
        return decoded

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if any(b in clean for b in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")):
                return False
            ready_net = (not self.enable_net) or ("dhcpd: leased" in clean)
            if ("for commands." in clean and "Clock probe PASS" in clean and
                    ready_net and (time.monotonic() - last_rx) >= 1.0):
                return True
            if self.proc.poll() is not None:
                return False
        return False

    def run_cmd(self, cmd: str, wait_markers: tuple[str, ...] = (),
                fail_markers: tuple[str, ...] = (), timeout_s: float = 30.0):
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode("ascii"))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump_once(0.05)
            delta = strip_ansi(self.text[start_idx:])
            if any(b in strip_ansi(self.text) for b in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]")):
                return False, delta
            if fail_markers and any(m in delta for m in fail_markers):
                return False, delta
            if wait_markers and any(m in delta for m in wait_markers):
                time.sleep(0.25)
                self.pump_once(0.05)
                return True, strip_ansi(self.text[start_idx:])
            if self.proc.poll() is not None:
                return False, delta
        return (not wait_markers), strip_ansi(self.text[start_idx:])

EXPECTED_TESTS = [
    "pty_job_control",
    "inotify_epoll",
    "pidfd_spawn",
    "dlopen_cycle",
    "system_popen",
    "linux_abi",
    "sovereign_posix",
    "leak_check",
]

LINE_RE = re.compile(r"\[POSIX\]\s+(\S+)\s+(PASS|FAIL)(?:\s+(.*))?")
SUMMARY_RE = re.compile(r"POSIX_CONF\s+(PASS|FAIL)\s+(\d+)/(\d+)(?:\s+(.*))?")


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS Phase 6 POSIX conformance probe")
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--mem", default="1024M")
    ap.add_argument("--log", default="build/posix_probe.log")
    ap.add_argument("--timeout", type=float, default=180.0)
    args = ap.parse_args()

    t0 = time.monotonic()
    checks = []
    serial_text = ""
    booted = False
    run_ok = False
    delta = ""

    try:
        with QemuSession(args.iso, args.disk, "/tmp/yamos_posix_p6.sock",
                         smp=args.smp, mem=args.mem) as q:
            booted = q.wait_boot(120.0)
            if booted:
                run_ok, delta = q.run_cmd(
                    "/bin/posix-conformance",
                    wait_markers=("POSIX_CONF ",),
                    fail_markers=("POSIX_CONF FAIL",),
                    timeout_s=args.timeout,
                )
            serial_text = strip_ansi(q.text)
    except Exception as exc:  # noqa: BLE001
        delta = f"probe exception: {exc}"
        serial_text = delta

    # Parse per-test lines and the final summary from the probe output.
    seen = {}
    for line in delta.splitlines():
        m = LINE_RE.search(line)
        if m:
            seen[m.group(1)] = (m.group(2) == "PASS", (m.group(3) or "").strip())
    summ = None
    for line in delta.splitlines():
        m = SUMMARY_RE.search(line)
        if m:
            summ = m

    summary_ok = bool(summ and summ.group(1) == "PASS"
                      and int(summ.group(2)) == len(EXPECTED_TESTS)
                      and int(summ.group(3)) == len(EXPECTED_TESTS))

    for name in EXPECTED_TESTS:
        ok, detail = seen.get(name, (False, "missing [POSIX] result line"))
        if ok and not summary_ok:
            ok = False
            detail = f"summary line not PASS {len(EXPECTED_TESTS)}/{len(EXPECTED_TESTS)}"
        checks.append({
            "name": name,
            "passed": bool(ok and run_ok),
            "duration_s": 0.0,
            "detail": detail or "PASS",
        })

    clean = (booted and "PANIC" not in serial_text
             and "Kernel EXCEPTION" not in serial_text
             and "[LOCKDEP]" not in serial_text)
    checks.append({
        "name": "clean_serial_boot",
        "passed": bool(clean),
        "duration_s": 0.0,
        "detail": "boot clean" if clean else (
            f"booted={booted} panic={'PANIC' in serial_text} "
            f"exc={'Kernel EXCEPTION' in serial_text} "
            f"lockdep={'[LOCKDEP]' in serial_text}"),
    })

    duration = round(time.monotonic() - t0, 2)
    write_reports("posix_probe", checks, duration, os.path.join(REPO, "build"))

    os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
    with open(os.path.join(REPO, args.log), "w", encoding="utf-8") as f:
        f.write(f"=== posix_probe (duration={duration}s) ===\n")
        f.write(delta)
        f.write("\n=== serial tail ===\n")
        f.write(serial_text[-8000:])

    passed = sum(1 for c in checks if c["passed"])
    total = len(checks)
    for c in checks:
        print(f"[POSIX] {'PASS' if c['passed'] else 'FAIL'} {c['name']} :: {c['detail']}")
    print(f"[POSIX-GATE] RESULT: {passed}/{total} passed in {duration}s")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
