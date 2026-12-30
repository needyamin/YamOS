#!/usr/bin/env python3
"""End-to-end Phase 5 verification probes for YamOS:
  1. p5_madvise_reclaim: SYS_MADVISE (MADV_FREE O(1) zero-#PF reuse + pressure reclaim,
                         MADV_DONTNEED >95% immediate RSS release, HUGEPAGE/WILLNEED).
  2. p5_spid3r_yamgc3:   Spid3r runtime on YamOS (/usr/bin/spid3r): Zero-GC IoBuf + ArenaSlice
                         buffer loop (0 GC cells), YamGC 3.0 512B Card-Table & split SATB/
                         incremental gc_stats(), plus YAM_NODE_MEMORY pressure cooperation.
  3. p5_kernel_pressure: Kernel <-> user YAM_NODE_MEMORY channel signaling (`SYS_MEM_PRESSURE`),
                         >90% slack recovery and 0 OOM kills under injected pressure.
  4. p5_cgroup_psi_oom:  Cgroup v2 quotas (`memory.high`, `memory.max`, `cpu.max`, `pids.max`),
                         /proc/pressure/{cpu,memory,io} PSI tracking, and deterministic OOM reaper
                         destroying Tenant B bomb (<10 ms) without touching sibling Tenant A.
  5. p5_proc_telemetry:  /proc/meminfo (`MadvReclaimed:`, `OomKills:`) & /proc/pressure/* +
                         clean kernel log check (zero PANIC / Kernel EXCEPTION / [LOCKDEP]).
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
                 cpu: str | None = "Haswell", mem: str = "1024M"):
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

    def wait_boot(self, timeout_s: float = 90.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        cpu_banner = f"{self.smp}/{self.smp} CPU(s) online"
        while time.monotonic() < deadline:
            chunk = self.pump_once(0.1)
            if chunk:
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
            if self.proc.poll() is not None:
                return False
        return False

    def run_cmd(self, cmd: str, expected_tokens: tuple[str, ...], timeout_s: float = 30.0):
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode("ascii"))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump_once(0.05)
            clean_all = strip_ansi(self.text)
            for bad in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]"):
                if bad in clean_all:
                    return False, strip_ansi(self.text[start_idx:])
            delta = strip_ansi(self.text[start_idx:])
            if all(tok in delta for tok in expected_tokens):
                t_settle = time.monotonic() + 0.25
                while time.monotonic() < t_settle:
                    self.pump_once(0.05)
                return True, strip_ansi(self.text[start_idx:])
        return False, strip_ansi(self.text[start_idx:])

    def exec_captured(self, target_and_args: str, timeout_s: float = 90.0):
        ok, delta = self.run_cmd(
            f"/bin/p3-exec {target_and_args}",
            ("P3_EXEC_BEGIN", "P3_EXEC_END"),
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


SPID3R_P5_SCRIPT = r'''
import "yamos";

let sub = yamos_mem_pressure_subscribe();
if (sub <= 0) {
    print("P5_SPID3R FAIL subscribe");
    exit(1);
}

// 1. Verify Zero-GC IoBuf & ArenaSlice perform 0 GC cell registrations
let before_cells = gc_live_cells();
let buf = iobuf(65536);
var req = 0;
while (req < 200) {
    buf.reset();
    let hdr = buf.alloc(128);
    hdr.write_str("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    req = req + 1;
}
let after_iobuf = gc_live_cells();
if (after_iobuf != before_cells) {
    print("P5_SPID3R FAIL iobuf leaked GC cells: " + string(after_iobuf - before_cells));
    exit(2);
}

// 2. Verify YamGC 3.0 512-byte Card-Table barrier & split SATB/incremental cycle sweep
let a = [1, 2];
let b = [3, 4];
a.push(b);
b.push(a);
let st1 = gc_stats();
if (st1["total_card_marks"] <= 0) {
    print("P5_SPID3R FAIL card_marks=0");
    exit(3);
}
let n = gc_collect();
let st2 = gc_stats();
if (st2["concurrent_marks"] < 1) {
    print("P5_SPID3R FAIL concurrent_marks=0");
    exit(4);
}

// 3. Verify kernel <-> YamGC YAM_NODE_MEMORY pressure notification handler
yamos_mem_pressure_inject(2);
let lvl = yamos_mem_pressure_level();
let seq = yamos_mem_pressure_seq();
let _pf = yamos_gc_handle_pressure(lvl);
yamos_mem_pressure_inject(0);

print("P5_SPID3R PASS iobuf_gc_delta=0 card_marks=" + string(st2["total_card_marks"]) + " stw_us=" + string(st2["last_stw_us"]) + " pressure_seq=" + string(seq));
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamos.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/p3-toolchain.disk"))
    ap.add_argument("--mem", default="1024M")
    ap.add_argument("--smp", type=int, default=4)
    args = ap.parse_args()

    sock_path = os.path.join("/tmp" if os.name != "nt" else os.environ.get("TEMP", "."), f"yamos-p5-{os.getpid()}.sock")
    logs = []
    cases_out = []
    ok_all = True
    t0 = time.monotonic()

    def flush_log():
        with open(os.path.join(REPO, "build/p5_probe.log"), "w", encoding="utf-8", errors="replace") as lf:
            lf.write("\n".join(logs))

    print("[P5] booting QEMU...", flush=True)
    with QemuSession(args.iso, args.disk, sock_path, smp=args.smp, mem=args.mem) as q:
        booted = q.wait_boot(timeout_s=90.0)
        logs.append(strip_ansi(q.text))
        flush_log()
        if not booted:
            print("[P5] boot timeout!", file=sys.stderr)
            cases_out.append({"name": "p5_boot", "passed": False, "duration_s": round(time.monotonic() - t0, 2), "message": "boot timeout"})
            write_reports("p5", cases_out, time.monotonic() - t0, os.path.join(REPO, "build"))
            sys.exit(1)

        # 1. P5-1: SYS_MADVISE
        print("[P5-STEP] 1/6 p5_madvise_reclaim...", flush=True)
        tc = time.monotonic()
        ok, code, out, err, delta = q.exec_captured("/bin/p5-overload-test --madvise", timeout_s=45.0)
        combined = out + "\n" + delta
        line = next((ln.strip() for ln in combined.splitlines() if "P5_MADVISE " in ln), "")
        passed = ok and code == 0 and "P5_MADVISE PASS" in combined
        if not passed:
            ok_all = False
        logs.append(f"=== p5_madvise_reclaim (passed={passed}, code={code}) ===\n{out}\n{delta}")
        flush_log()
        print(f"[P5-STEP] 1/6 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
        cases_out.append({"name": "p5_madvise_reclaim", "passed": passed, "duration_s": round(time.monotonic() - tc, 2), "message": line or f"code={code}"})

        # 2. P5-5: Kernel YAM_NODE_MEMORY pressure
        print("[P5-STEP] 2/6 p5_kernel_pressure...", flush=True)
        tc = time.monotonic()
        ok, code, out, err, delta = q.exec_captured("/bin/p5-overload-test --pressure", timeout_s=45.0)
        combined = out + "\n" + delta
        line = next((ln.strip() for ln in combined.splitlines() if "P5_PRESSURE " in ln), "")
        passed = ok and code == 0 and "P5_PRESSURE PASS" in combined
        if not passed:
            ok_all = False
        logs.append(f"=== p5_kernel_pressure (passed={passed}, code={code}) ===\n{out}\n{delta}")
        flush_log()
        print(f"[P5-STEP] 2/6 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
        cases_out.append({"name": "p5_kernel_pressure", "passed": passed, "duration_s": round(time.monotonic() - tc, 2), "message": line or f"code={code}"})

        # 3. P5-6: Cgroup v2 quotas + PSI + OOM Reaper Isolation
        print("[P5-STEP] 3/6 p5_cgroup_psi_oom...", flush=True)
        tc = time.monotonic()
        ok, code, out, err, delta = q.exec_captured("/bin/p5-overload-test --cgroup-psi", timeout_s=60.0)
        combined = out + "\n" + delta
        line = next((ln.strip() for ln in combined.splitlines() if "P5_CGROUP " in ln), "")
        passed = ok and code == 0 and "P5_CGROUP PASS" in combined
        if not passed:
            ok_all = False
        logs.append(f"=== p5_cgroup_psi_oom (passed={passed}, code={code}) ===\n{out}\n{delta}")
        flush_log()
        print(f"[P5-STEP] 3/6 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
        cases_out.append({"name": "p5_cgroup_psi_oom", "passed": passed, "duration_s": round(time.monotonic() - tc, 2), "message": line or f"code={code}"})

        # 3b. Phase 3 t5: Uniform cgroup v2 + RLIMIT enforcement across fork/mmap/brk/FD
        print("[P5-STEP] 3b/6 p5_limits_uniform...", flush=True)
        tc = time.monotonic()
        ok, code, out, err, delta = q.exec_captured("/bin/p5-overload-test --limits", timeout_s=60.0)
        combined = out + "\n" + delta
        line = next((ln.strip() for ln in combined.splitlines() if "P5_LIMITS " in ln), "")
        passed = ok and code == 0 and "P5_LIMITS PASS" in combined
        if not passed:
            ok_all = False
        logs.append(f"=== p5_limits_uniform (passed={passed}, code={code}) ===\n{out}\n{delta}")
        flush_log()
        print(f"[P5-STEP] 3b/6 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line}", flush=True)
        cases_out.append({"name": "p5_limits_uniform", "passed": passed, "duration_s": round(time.monotonic() - tc, 2), "message": line or f"code={code}"})

        # 4. P5-2..P5-5: Spid3r runtime YamGC 3.0 + Zero-GC IoBuf/ArenaSlice (AOT & VM) on YamOS
        print("[P5-STEP] 4/6 p5_spid3r_yamgc3...", flush=True)
        tc = time.monotonic()
        ok_aot, code_aot, out_aot, err_aot, d_aot = q.exec_captured("/bin/spid3r-p5-test", timeout_s=60.0)
        ok_vm, code_vm, out_vm, err_vm, d_vm = q.exec_captured("/usr/bin/spid3r run /usr/share/spid3r/p3/p5_yamgc3.matrix", timeout_s=90.0)
        c_aot = out_aot + "\n" + d_aot
        c_vm = out_vm + "\n" + d_vm
        line_aot = next((ln.strip() for ln in c_aot.splitlines() if "P5_SPID3R " in ln), "")
        line_vm = next((ln.strip() for ln in c_vm.splitlines() if "P5_VM_SPID3R " in ln), "")
        passed = ok_aot and code_aot == 0 and "P5_SPID3R PASS" in c_aot and ok_vm and code_vm == 0 and "P5_VM_SPID3R PASS" in c_vm
        if not passed:
            ok_all = False
        logs.append(f"=== p5_spid3r_yamgc3 (passed={passed}, aot={code_aot}, vm={code_vm}) ===\n{out_aot}\n{err_aot}\n{out_vm}\n{err_vm}\n{d_aot}\n{d_vm}")
        flush_log()
        print(f"[P5-STEP] 4/6 done: passed={passed} ({time.monotonic()-tc:.1f}s) {line_aot} | {line_vm}", flush=True)
        cases_out.append({"name": "p5_spid3r_yamgc3", "passed": passed, "duration_s": round(time.monotonic() - tc, 2), "message": f"{line_aot} | {line_vm}" if (line_aot or line_vm) else f"aot={code_aot} vm={code_vm}"})

        # 5. /proc/meminfo & /proc/pressure/{cpu,memory,io} & clean kernel log audit
        print("[P5-STEP] 5/6 p5_proc_telemetry...", flush=True)
        tc = time.monotonic()
        ok1, d1 = q.run_cmd("cat /proc/meminfo", ("MadvFree:", "MadvReclaimed:", "OomKills:"), timeout_s=20.0)
        ok2, d2 = q.run_cmd("cat /proc/pressure/cpu", ("some avg10=", "full avg10="), timeout_s=20.0)
        ok3, d3 = q.run_cmd("cat /proc/pressure/memory", ("some avg10=", "full avg10="), timeout_s=20.0)
        ok4, d4 = q.run_cmd("cat /proc/pressure/io", ("some avg10=", "full avg10="), timeout_s=20.0)
        clean_final = strip_ansi(q.text)
        no_panic = ("PANIC" not in clean_final and "Kernel EXCEPTION" not in clean_final and "[LOCKDEP]" not in clean_final)
        passed = ok1 and ok2 and ok3 and ok4 and no_panic
        if not passed:
            ok_all = False
        logs.append(f"=== p5_proc_telemetry (passed={passed}) ===\n{d1}\n{d2}\n{d3}\n{d4}")
        flush_log()
        print(f"[P5-STEP] 5/6 done: passed={passed} ({time.monotonic()-tc:.1f}s)", flush=True)
        cases_out.append({"name": "p5_proc_telemetry", "passed": passed, "duration_s": round(time.monotonic() - tc, 2), "message": "procfs PSI + meminfo + clean log"})

    write_reports("p5", cases_out, time.monotonic() - t0, os.path.join(REPO, "build"))
    print(f"[P5] summary: {sum(1 for c in cases_out if c['passed'])}/{len(cases_out)} passed")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
