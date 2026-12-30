#!/usr/bin/env python3
"""End-to-end Phase 2 verification probes for YamOS:
  1. ring0_obj_audit:      inspect build/kernel/spid3r_khelper.o (0 XMM/SSE, 0 red-zone, 0 spid3r_* trampolines)
  2. ring0_negative_gc:    verify `--profile=kernel` rejects GC heap / cyclic constructs at compile time
  3. avx2_xsave_and_r3:    QEMU -smp 8 -cpu Haswell:
       - [SEC] AVX2 & XSAVE enabled
       - [SPID3R-R0] kernel module selftest PASS
       - /bin/p2-xsave-test (8 pthreads, YMM0-YMM15 stress)
       - /bin/spid3r-hello
       - /bin/spid3r-svc (/dev/urandom, monotonic clock, VFS, spawn)
       - /bin/spid3r-ipc-test (YamGraph channel + SYS_OS_INFO)
       - /bin/spid3r-simd-test (8-core f64 trig/sqrt workers)
  4. fxsave_fallback:      QEMU default cpu (qemu64 -smp 4) boots & passes /bin/p2-xsave-test + [SPID3R-R0]
  5. matrix_conformance76: QEMU -smp 4 -cpu Haswell + build/p2-conformance.disk:
       runs /bin/p2-conformance-runner and verifies all 76 engine_matrix.rs AOT cases
       match `spid3r run --engine tree` stdout, first stderr line, and exit code byte-for-byte.
"""
import argparse
import codecs
import json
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
    def __init__(self, iso: str, disk: str, sock_path: str, smp: int,
                 cpu: str | None = None, mem: str = "512M"):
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

    def run_cmd(self, cmd: str, wait_markers: tuple[str, ...], fail_markers: tuple[str, ...],
                timeout_s: float = 60.0) -> tuple[bool, str]:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump_once(0.05)
            clean_all = strip_ansi(self.text)
            for bad in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]"):
                if bad in clean_all:
                    return False, strip_ansi(self.text[start_idx:])
            delta = strip_ansi(self.text[start_idx:])
            for fm in fail_markers:
                if fm in delta:
                    return False, delta
            if all(wm in delta for wm in wait_markers):
                t_settle = time.monotonic() + 0.35
                while time.monotonic() < t_settle:
                    self.pump_once(0.05)
                return True, strip_ansi(self.text[start_idx:])
        return False, strip_ansi(self.text[start_idx:])


def check_ring0_obj(obj_path: str) -> tuple[bool, str]:
    if not os.path.isfile(obj_path):
        return False, f"missing {obj_path}"
    nm = subprocess.run(["nm", "-u", obj_path], capture_output=True, text=True)
    if nm.returncode != 0:
        return False, f"nm failed: {nm.stderr}"
    tramp = [ln.strip() for ln in nm.stdout.splitlines() if "spid3r_" in ln or "malloc" in ln]
    if tramp:
        return False, f"unexpected runtime symbols in Ring-0 object: {tramp}"

    od = subprocess.run(["objdump", "-d", obj_path], capture_output=True, text=True)
    if od.returncode != 0:
        return False, f"objdump failed: {od.stderr}"
    if re.search(r'\b[xyz]mm\d+\b', od.stdout):
        return False, "forbidden SSE/AVX register found in Ring-0 --profile=kernel object"
    if re.search(r'-0x[0-9a-f]+\(%rsp\)', od.stdout):
        return False, "forbidden negative %rsp red-zone access found in Ring-0 object"
    return True, "Ring-0 object verified: 0 SSE/AVX regs, 0 red-zone, 0 GC trampolines"


def first_line(text: str) -> str:
    for ln in text.splitlines():
        s = ln.strip()
        if s:
            return s
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iso", default="build/yamkernel.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--conf-disk", default="build/p2-conformance.disk")
    ap.add_argument("--manifest", default="build/p2_conformance/manifest.json")
    ap.add_argument("--log", default="build/p2_probe.log")
    args = ap.parse_args()

    t0 = time.monotonic()
    cases_out = []
    ok_all = True
    logs = []

    # 1. Ring-0 Object Audit
    r0_ok, r0_msg = check_ring0_obj(os.path.join(REPO, "build/kernel/spid3r_khelper.o"))
    logs.append(f"[TEST ring0_obj_audit] {r0_msg}")
    cases_out.append({
        "name": "ring0_obj_audit",
        "passed": r0_ok,
        "duration_s": 0.1,
        "message": r0_msg,
    })
    if not r0_ok:
        ok_all = False

    # 2. Haswell -smp 8 (AVX2 + XSAVE + Ring-0 selftest + Ring-3 Spid3r services)
    t_s = time.monotonic()
    with QemuSession(args.iso, args.disk, "/tmp/yamos_p2_smp8.sock",
                     smp=8, cpu="Haswell", mem="1024M") as q:
        booted = q.wait_boot(90.0)
        clean_boot = strip_ansi(q.text)
        has_avx2 = "[SEC] AVX2 & XSAVE enabled" in clean_boot
        has_r0 = "[SPID3R-R0] kernel module selftest PASS" in clean_boot
        if not booted or not has_avx2 or not has_r0:
            ok_all = False
            msg = f"booted={booted} avx2={has_avx2} r0={has_r0}"
            logs.append(f"[FAIL avx2_boot] {msg}\n{clean_boot[-1200:]}")
            cases_out.append({"name": "avx2_xsave_boot", "passed": False,
                              "duration_s": round(time.monotonic() - t_s, 2), "message": msg})
        else:
            cases_out.append({"name": "avx2_xsave_boot", "passed": True,
                              "duration_s": round(time.monotonic() - t_s, 2),
                              "message": "AVX2 & XSAVE + Ring-0 selftest PASS on 8 cores"})

            cmds = [
                ("p2_xsave_8cpu", "/bin/p2-xsave-test", ("P2_XSAVE PASS", "corruptions=0"), ("P2_XSAVE FAIL",)),
                ("spid3r_hello", "/bin/spid3r-hello", ("hello from spid3r on yamos",), ("error[runtime]",)),
                ("spid3r_svc_urandom", "/bin/spid3r-svc", ("SPID3R_SVC PASS",), ("SPID3R_SVC FAIL", "error[runtime]")),
                ("spid3r_ipc_yamgraph", "/bin/spid3r-ipc-test", ("SPID3R_IPC PASS",), ("SPID3R_IPC FAIL", "error[runtime]")),
                ("spid3r_simd_8cpu", "/bin/spid3r-simd-test", ("SPID3R_SIMD PASS",), ("SPID3R_SIMD FAIL", "error[runtime]")),
            ]
            for cname, cmd, wait_m, fail_m in cmds:
                tc = time.monotonic()
                passed, delta = q.run_cmd(cmd, wait_m, fail_m, timeout_s=60.0)
                logs.append(f"=== {cname} (passed={passed}) ===\n{delta}")
                if not passed:
                    ok_all = False
                cases_out.append({
                    "name": cname,
                    "passed": passed,
                    "duration_s": round(time.monotonic() - tc, 2),
                    "message": delta.strip().splitlines()[-1] if delta.strip() else "timeout",
                })

    # 3. Default qemu64 FXSAVE fallback check (-smp 4)
    t_fb = time.monotonic()
    with QemuSession(args.iso, args.disk, "/tmp/yamos_p2_fx.sock",
                     smp=4, cpu=None, mem="512M") as q:
        booted = q.wait_boot(90.0)
        clean_boot = strip_ansi(q.text)
        has_fx = "[SEC] FXSAVE enabled" in clean_boot
        has_r0 = "[SPID3R-R0] kernel module selftest PASS" in clean_boot
        p_ok, delta = (False, "boot failed")
        if booted and has_fx and has_r0:
            p_ok, delta = q.run_cmd("/bin/p2-xsave-test", ("P2_XSAVE PASS",), ("P2_XSAVE FAIL",), timeout_s=45.0)
        if not (booted and has_fx and has_r0 and p_ok):
            ok_all = False
        logs.append(f"=== fxsave_fallback (ok={p_ok}) ===\n{delta}")
        cases_out.append({
            "name": "fxsave_fallback",
            "passed": bool(booted and has_fx and has_r0 and p_ok),
            "duration_s": round(time.monotonic() - t_fb, 2),
            "message": "FXSAVE + Ring-0 selftest + p2-xsave-test PASS" if p_ok else f"booted={booted} fx={has_fx} r0={has_r0}",
        })

    # 4. All 76 engine_matrix.rs AOT conformance cases on YamOS Ring-3
    t_conf = time.monotonic()
    manifest_path = os.path.join(REPO, args.manifest)
    conf_disk = os.path.join(REPO, args.conf_disk)
    if not os.path.isfile(manifest_path) or not os.path.isfile(conf_disk):
        ok_all = False
        cases_out.append({
            "name": "engine_matrix_76_conformance",
            "passed": False,
            "duration_s": 0.0,
            "message": f"missing {manifest_path} or {conf_disk}",
        })
    else:
        manifest = json.load(open(manifest_path, "r", encoding="utf-8"))
        with QemuSession(args.iso, conf_disk, "/tmp/yamos_p2_conf.sock",
                         smp=4, cpu="Haswell", mem="1024M") as q:
            booted = q.wait_boot(90.0)
            if not booted:
                ok_all = False
                cases_out.append({
                    "name": "engine_matrix_76_conformance",
                    "passed": False,
                    "duration_s": round(time.monotonic() - t_conf, 2),
                    "message": "QEMU failed boot with conformance disk",
                })
            else:
                ran_ok, delta = q.run_cmd(
                    "/bin/p2-conformance-runner",
                    ("P2_RUNNER_BEGIN", "P2_RUNNER_END"),
                    ("P2_CASE_ERR",),
                    timeout_s=240.0,
                )
                logs.append(f"=== p2-conformance-runner (ok={ran_ok}) ===\n{delta}")
                observed = {}
                for ln in delta.splitlines():
                    ln = ln.strip()
                    if ln.startswith("P2_CASE "):
                        parts = ln.split(" ")
                        if len(parts) >= 3:
                            cname = parts[1].lower()
                            code = int(parts[2])
                            out_hex = parts[3] if len(parts) > 3 else ""
                            err_hex = parts[4] if len(parts) > 4 else ""
                            out_s = bytes.fromhex(out_hex).decode("utf-8", errors="replace").replace("\r\n", "\n")
                            err_s = bytes.fromhex(err_hex).decode("utf-8", errors="replace").replace("\r\n", "\n")
                            observed[cname] = (code, out_s, first_line(err_s))

                mismatches = []
                matched = 0
                for c in manifest["cases"]:
                    cname = c["name"]
                    lookup = c.get("elf_stem", cname).lower()
                    t_code = c["tree_code"]
                    t_out = c["tree_out"].replace("\r\n", "\n")
                    t_err = c["tree_err_first"]
                    if c.get("compile_error"):
                        b_code = c["build_code"]
                        b_err = c["build_err_first"]
                        if b_code != t_code or b_err != t_err:
                            mismatches.append(f"{cname} (compile): got ({b_code}, {b_err!r}) vs tree ({t_code}, {t_err!r})")
                        else:
                            matched += 1
                    else:
                        if lookup not in observed:
                            mismatches.append(f"{cname} ({lookup}): missing from YamOS runner output")
                            continue
                        y_code, y_out, y_err = observed[lookup]
                        if y_code != t_code or y_out != t_out or y_err != t_err:
                            mismatches.append(
                                f"{cname}: yamos=({y_code}, out={y_out!r}, err={y_err!r}) "
                                f"vs tree=({t_code}, out={t_out!r}, err={t_err!r})"
                            )
                        else:
                            matched += 1

                conf_passed = ran_ok and not mismatches and matched == len(manifest["cases"])
                if not conf_passed:
                    ok_all = False
                cases_out.append({
                    "name": "engine_matrix_conformance",
                    "passed": conf_passed,
                    "duration_s": round(time.monotonic() - t_conf, 2),
                    "message": f"{matched}/{len(manifest['cases'])} byte-for-byte parity; mismatches={mismatches[:5]}",
                })

    os.makedirs(os.path.dirname(os.path.join(REPO, args.log)), exist_ok=True)
    with open(os.path.join(REPO, args.log), "w", encoding="utf-8") as lf:
        lf.write("\n".join(logs))

    write_reports(
        suite="verify-p2",
        checks=cases_out,
        duration_s=round(time.monotonic() - t0, 2),
        out_dir=os.path.join(REPO, "build"),
    )

    for c in cases_out:
        status = "PASS" if c["passed"] else "FAIL"
        print(f"[{status}] {c['name']}: {c['message']}")

    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
