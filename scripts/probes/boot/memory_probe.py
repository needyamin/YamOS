#!/usr/bin/env python3
"""End-to-end Phase 4 verification probes for YamOS:
  1. p4_boot_64g_vmemmap:  Boot QEMU with -m 64G -smp 4, verify sparse 4 TiB vmemmap
                          selftest, buddy/PCP audit, and 64 GiB RAM detection.
  2. p4_pcp_64threads:    64-thread concurrent mmap/munmap fast-path PCP benchmark.
  3. p4_anon_16g_zeropage: 16 GiB MAP_ANONYMOUS instant map + shared zero-page + CoW.
  4. p4_fault_48g_huge:   48 GiB faulted concurrently across threads + 2 MiB MAP_HUGETLB CoW.
  5. p4_growsdown_guard:  MAP_GROWSDOWN auto-expanding stack + unmapped guard page fault.
  6. p4_pagecache_reclaim: Unified radix file page cache (>95% hit rate), MAP_SHARED
                          mmap(fd), dirty writeback, and clean page reclaim.
  7. p4_proc_meminfo:     Live /proc/meminfo telemetry check.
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
    def __init__(self, iso: str, disk: str, sock_path: str, smp: int = 4,
                 cpu: str | None = "Haswell", mem: str = "64G"):
        self.iso = iso
        self.disk = disk
        self.sock_path = sock_path
        self.smp = smp
        self.cpu = cpu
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
        if self.cpu:
            qemu.extend(["-cpu", self.cpu])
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

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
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
                cpu_banner in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_markers: tuple[str, ...], fail_markers: tuple[str, ...] = (),
                timeout_s: float = 120.0) -> tuple[bool, str]:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump_once(0.05)
            clean_all = strip_ansi(self.text)
            for bad in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]"):
                if bad in clean_all:
                    t_panic = time.monotonic() + 1.5
                    while time.monotonic() < t_panic:
                        self.pump_once(0.05)
                    return False, strip_ansi(self.text[start_idx:])
            delta = strip_ansi(self.text[start_idx:])
            for fm in fail_markers:
                if fm in delta:
                    return False, delta
            if all(wm in delta for wm in wait_markers):
                t_settle = time.monotonic() + 0.25
                while time.monotonic() < t_settle:
                    self.pump_once(0.05)
                return True, strip_ansi(self.text[start_idx:])
        return False, strip_ansi(self.text[start_idx:])

    def exec_captured(self, target_and_args: str, timeout_s: float = 120.0) -> tuple[bool, int, str, str, str]:
        ok, delta = self.run_cmd(
            f"/bin/p3-exec {target_and_args}",
            ("P3_EXEC_BEGIN", "P3_EXEC_END"),
            ("P3_EXEC_ERR fork", "P3_EXEC_ERR waitpid", "P3_EXEC_ERR usage"),
            timeout_s=timeout_s,
        )
        if not ok:
            return False, -1, "", "", delta
        code = -1
        out_hex = ""
        err_hex = ""
        for ln in delta.splitlines():
            s = ln.strip()
            if s.startswith("P3_EXEC_CODE "):
                code = int(s.split(" ", 1)[1])
            elif s.startswith("P3_EXEC_OUT "):
                out_hex = s.split(" ", 1)[1].strip() if " " in s else ""
            elif s.startswith("P3_EXEC_ERR "):
                err_hex = s.split(" ", 1)[1].strip() if " " in s else ""
        out_s = bytes.fromhex(out_hex).decode("utf-8", errors="replace").replace("\r\n", "\n") if out_hex else ""
        err_s = bytes.fromhex(err_hex).decode("utf-8", errors="replace").replace("\r\n", "\n") if err_hex else ""
        return True, code, out_s, err_s, delta


def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for ln in text.splitlines():
        for tok in ln.strip().split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                out[k] = v
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--mem", default="64G")
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--log", default="build/p4_probe.log")
    args = ap.parse_args()

    t0 = time.monotonic()
    cases_out = []
    ok_all = True
    logs = []

    log_path = os.path.join(REPO, args.log)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    def flush_log():
        with open(log_path, "w", encoding="utf-8") as f:
            f.write("\n\n".join(logs) + "\n")

    with QemuSession(os.path.join(REPO, args.iso), os.path.join(REPO, args.disk),
                     "/tmp/yamos_p4_probe.sock", smp=args.smp, cpu="Haswell", mem=args.mem) as q:
        print(f"[P4-STEP] 1/8 Booting QEMU (-m {args.mem} -smp {args.smp})...", flush=True)
        booted = q.wait_boot(120.0)
        boot_clean = strip_ansi(q.text)
        logs.append("=== BOOT LOG ===\n" + boot_clean)
        flush_log()

        if not booted:
            ok_all = False
            cases_out.append({
                "name": "p4_boot_64g_vmemmap",
                "passed": False,
                "duration_s": round(time.monotonic() - t0, 2),
                "message": "QEMU -m 64G boot failed or panic/lockdep triggered",
            })
        else:
            # 1. Boot selftests + 64G SYS_MEM_INFO
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/p4-mm-test --info", timeout_s=30.0)
            combined = out + "\n" + delta
            kv = parse_kv(combined)
            total_mb = int(kv.get("total_mb", "0"))
            vmemmap_kb = int(kv.get("vmemmap_kb", "0"))
            sparse_4t_pass = "Sparse 4 TiB vmemmap (O(1) pfn_to_page + 2 MiB delta): PASS" in boot_clean
            buddy_audit_pass = "Zone audit 1000-cycle stress: PASS" in boot_clean
            pc_selftest_pass = bool(re.search(r"\[PAGECACHE\] Radix hit_rate=.*: PASS", boot_clean))
            passed = (ok and code == 0 and total_mb >= 60000 and vmemmap_kb > 0 and
                      sparse_4t_pass and buddy_audit_pass and pc_selftest_pass)
            if not passed:
                ok_all = False
            logs.append(f"=== p4_boot_64g_vmemmap (passed={passed}, code={code}) ===\nOUT={out}\nDELTA={delta[-1500:]}")
            flush_log()
            print(f"[P4-STEP] 1/8 done: passed={passed} total_mb={total_mb} vmemmap_kb={vmemmap_kb} ({time.monotonic()-tc:.1f}s)", flush=True)
            cases_out.append({
                "name": "p4_boot_64g_vmemmap",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": f"total_mb={total_mb} vmemmap_kb={vmemmap_kb} 4TiB_sparse={sparse_4t_pass}",
            })

            # 2. 64-thread concurrent mmap/munmap PCP fast-path
            print("[P4-STEP] 2/8 p4_pcp_64threads...", flush=True)
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/p4-mm-test --pcp64", timeout_s=90.0)
            combined = out + "\n" + delta
            line = next((ln.strip() for ln in combined.splitlines() if "P4_PCP64 " in ln), "")
            passed = ok and code == 0 and "P4_PCP64 PASS" in combined
            if not passed:
                ok_all = False
            logs.append(f"=== p4_pcp_64threads (passed={passed}, code={code}) ===\n{delta}")
            flush_log()
            print(f"[P4-STEP] 2/8 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
            cases_out.append({
                "name": "p4_pcp_64threads",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": line if line else f"code={code}",
            })

            # 3. 16 GiB MAP_ANONYMOUS instant mmap + zero-page + CoW
            print("[P4-STEP] 3/8 p4_anon_16g_zeropage...", flush=True)
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/p4-mm-test --anon16g", timeout_s=45.0)
            combined = out + "\n" + delta
            line = next((ln.strip() for ln in combined.splitlines() if "P4_ANON16G " in ln), "")
            passed = ok and code == 0 and "P4_ANON16G PASS" in combined
            if not passed:
                ok_all = False
            logs.append(f"=== p4_anon_16g_zeropage (passed={passed}, code={code}) ===\n{delta}")
            flush_log()
            print(f"[P4-STEP] 3/8 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
            cases_out.append({
                "name": "p4_anon_16g_zeropage",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": line if line else f"code={code}",
            })

            # 4. 48 GiB fault across concurrent threads + 2 MiB MAP_HUGETLB CoW
            print("[P4-STEP] 4/8 p4_fault_48g_huge...", flush=True)
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/p4-mm-test --fault48g", timeout_s=120.0)
            combined = out + "\n" + delta
            line = next((ln.strip() for ln in combined.splitlines() if "P4_FAULT48G " in ln), "")
            passed = ok and code == 0 and "P4_FAULT48G PASS" in combined
            if not passed:
                ok_all = False
            logs.append(f"=== p4_fault_48g_huge (passed={passed}, code={code}) ===\n{delta}")
            flush_log()
            print(f"[P4-STEP] 4/8 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
            cases_out.append({
                "name": "p4_fault_48g_huge",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": line if line else f"code={code}",
            })

            # 5. MAP_GROWSDOWN stack expansion + guard page fault
            print("[P4-STEP] 5/8 p4_growsdown_guard...", flush=True)
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/p4-mm-test --growsdown", timeout_s=45.0)
            combined = out + "\n" + delta
            line = next((ln.strip() for ln in combined.splitlines() if "P4_GROWSDOWN " in ln), "")
            passed = ok and code == 0 and "P4_GROWSDOWN PASS" in combined
            if not passed:
                ok_all = False
            logs.append(f"=== p4_growsdown_guard (passed={passed}, code={code}) ===\n{delta}")
            flush_log()
            print(f"[P4-STEP] 5/8 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
            cases_out.append({
                "name": "p4_growsdown_guard",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": line if line else f"code={code}",
            })

            # 6. Unified radix page cache + MAP_SHARED + dirty writeback + clean reclaim
            print("[P4-STEP] 6/8 p4_pagecache_reclaim...", flush=True)
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/p4-mm-test --pagecache", timeout_s=60.0)
            combined = out + "\n" + delta
            line = next((ln.strip() for ln in combined.splitlines() if "P4_PAGECACHE " in ln), "")
            passed = ok and code == 0 and "P4_PAGECACHE PASS" in combined
            if not passed:
                ok_all = False
            logs.append(f"=== p4_pagecache_reclaim (passed={passed}, code={code}) ===\n{delta}")
            flush_log()
            print(f"[P4-STEP] 6/8 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
            cases_out.append({
                "name": "p4_pagecache_reclaim",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": line if line else f"code={code}",
            })

            # 7. /proc/meminfo & final clean check
            print("[P4-STEP] 7/8 p4_proc_meminfo...", flush=True)
            tc = time.monotonic()
            ok_cat, cat_delta = q.run_cmd("cat /proc/meminfo", ("MemTotal:", "VmemmapUsed:", "VmallocUsed:"), timeout_s=20.0)
            ok_end, code_end, out_end, _, delta_end = q.exec_captured("/bin/p4-mm-test --info", timeout_s=20.0)
            info_line = next((ln.strip() for ln in (out_end + "\n" + delta_end).splitlines() if "MEM_INFO " in ln), "")
            clean_final = strip_ansi(q.text)
            no_panic = ("PANIC" not in clean_final and "Kernel EXCEPTION" not in clean_final and "[LOCKDEP]" not in clean_final)
            passed = ok_cat and ok_end and code_end == 0 and no_panic
            if not passed:
                ok_all = False
            logs.append(f"=== p4_proc_meminfo (passed={passed}) ===\n{cat_delta}\n{delta_end}")
            flush_log()
            print(f"[P4-STEP] 7/8 done: passed={passed} ({time.monotonic()-tc:.1f}s) {info_line}", flush=True)
            cases_out.append({
                "name": "p4_proc_meminfo",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": info_line if info_line else "procfs/meminfo check",
            })

            # 8. Phase 3 t5: CoW/TLB stress, huge split, fail-inject, RLIMIT, kstats leak check
            print("[P4-STEP] 8/8 p4_cow_fail_stress...", flush=True)
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/p4-mm-test --stress", timeout_s=180.0)
            combined = out + "\n" + delta
            line = next((ln.strip() for ln in combined.splitlines() if "P4_STRESS " in ln), "")
            passed = ok and code == 0 and "P4_STRESS PASS" in combined
            if not passed:
                ok_all = False
            logs.append(f"=== p4_cow_fail_stress (passed={passed}, code={code}) ===\n{delta}")
            flush_log()
            print(f"[P4-STEP] 8/8 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
            cases_out.append({
                "name": "p4_cow_fail_stress",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": line if line else f"code={code}",
            })

    write_reports("p4", cases_out, time.monotonic() - t0, os.path.join(REPO, "build"))
    print(f"[P4] summary: {sum(1 for c in cases_out if c['passed'])}/{len(cases_out)} passed")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
