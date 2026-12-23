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
import os
import re
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts"))
from p2_probe import QemuSession, strip_ansi
from test_report import write_reports

EXPECTED_TESTS = [
    "pty_job_control",
    "inotify_epoll",
    "pidfd_spawn",
    "dlopen_cycle",
    "system_popen",
    "linux_abi",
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
            detail = "summary line not PASS 7/7"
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
