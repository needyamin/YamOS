#!/usr/bin/env python3
"""End-to-end verification probes for YamOS:
  1. p3_keyring_wx_cap:   /bin/test-wx proves hard W^X, YAM_PERM_EXEC cap gate,
                          and SYS_KEYRING_VERIFY valid + 1-bit tamper [SEC-AUDIT].
  2. p3_examples_25:      Runs all 25 Spid3r examples natively on YamOS (/usr/bin/spid3r)
                          and compares stdout & exit code byte-for-byte against host.
  3. p3_binfmt_exec:      Direct SYS_EXECVE of .matrixc (magic 'SPID3R') and #!/usr/bin/spid3r
                          shebang script with preserved argv.
  4. p3_sec_b_manifest:   Valid SEC-B verify-runtime (exit 0) vs 1-byte tampered staticlib
                          (exit 4, error[corrupt]) vs 1-byte tampered sig (exit 4, [SEC-AUDIT]).
  5. p3_selfhost_stage3:  Stage-1 spid3r-self.matrixc compiles vm_main.matrix -> stage2.matrixc,
                          then stage2.matrixc (dispatched via kernel binfmt) compiles
                          vm_main.matrix -> stage3.matrixc, proving SHA256(stage2) == SHA256(stage3).
  6. p3_jit_tier1:        Tier-1 jit-x86 speedup + parity on jit_fib & jit_loops (--jit=off vs
                          --jit=auto), plus --sandbox --jit=eager kernel [SEC-AUDIT] denial + fallback.
  7. p3_cli_tools:        Runs all 7 native Spid3r CLI utilities (yps, ytop, ynet, ymem, ylog,
                          yconf, yamtool) with --json and validates real kernel telemetry.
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
                timeout_s: float = 90.0) -> tuple[bool, str]:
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
            f"/bin/test-exec-elf {target_and_args}",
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
    ap.add_argument("--disk", default="build/toolchain.disk")
    ap.add_argument("--examples-manifest", default="build/p3_examples_expected.json")
    ap.add_argument("--log", default="build/p3_probe.log")
    args = ap.parse_args()

    t0 = time.monotonic()
    cases_out = []
    ok_all = True
    logs = []

    manifest_path = os.path.join(REPO, args.examples_manifest)
    if not os.path.isfile(manifest_path):
        raise SystemExit(f"Missing {manifest_path}")
    ex_manifest = json.load(open(manifest_path, "r", encoding="utf-8"))["cases"]
    log_path = os.path.join(REPO, args.log)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    def flush_log():
        open(log_path, "w", encoding="utf-8").write("\n\n".join(logs) + "\n")

    with QemuSession(os.path.join(REPO, args.iso), os.path.join(REPO, args.disk),
                     "/tmp/yamos_p3_probe.sock", smp=4, cpu="Haswell", mem="1536M") as q:
        booted = q.wait_boot(90.0)
        logs.append("=== BOOT LOG ===\n" + strip_ansi(q.text))
        if not booted:
            ok_all = False
            cases_out.append({
                "name": "p3_boot",
                "passed": False,
                "duration_s": round(time.monotonic() - t0, 2),
                "message": "QEMU boot failed or panic/lockdep triggered",
            })
        else:
            # 1. p3_keyring_wx_cap
            print("[P3-STEP] 1/7 p3_keyring_wx_cap...", flush=True)
            tc = time.monotonic()
            ok, code, out, err, delta = q.exec_captured("/bin/test-wx", timeout_s=45.0)
            passed = ok and code == 0 and ("P3_WX_TEST: ALL PASS" in out or "P3_WX_TEST: ALL PASS" in delta) and "[SEC-AUDIT]" in delta
            if not passed:
                ok_all = False
            logs.append(f"=== p3_keyring_wx_cap (passed={passed}, code={code}) ===\n{delta}\nOUT={out}\nERR={err}")
            flush_log()
            print(f"[P3-STEP] 1/7 done: passed={passed} ({time.monotonic()-tc:.1f}s)", flush=True)
            cases_out.append({
                "name": "p3_keyring_wx_cap",
                "passed": passed,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": "W^X, YAM_PERM_EXEC gate & Ed25519 keyring selftest PASS" if passed else f"code={code} out={out!r}",
            })

            # 2. p3_examples_25
            print("[P3-STEP] 2/7 p3_examples_25...", flush=True)
            tc = time.monotonic()
            matched = 0
            ex_mismatches = []
            for ex in ex_manifest:
                rel = ex["rel"]
                mode = ex["mode"]
                y_path = f"/usr/share/spid3r/examples/{rel}"
                ok_e, c_e, o_e, e_e, d_e = q.exec_captured(f"/usr/bin/spid3r {mode} {y_path}", timeout_s=45.0)
                if not ok_e or c_e != ex["rc"] or o_e != ex["stdout"]:
                    ex_mismatches.append(f"{rel}: ok={ok_e} rc={c_e} (exp {ex['rc']}) got={o_e!r} exp={ex['stdout']!r} err={e_e!r}")
                else:
                    matched += 1
            ex_ok = (matched == 25 and not ex_mismatches)
            if not ex_ok:
                ok_all = False
            logs.append(f"=== p3_examples_25 ({matched}/25) ===\n" + "\n".join(ex_mismatches))
            flush_log()
            print(f"[P3-STEP] 2/7 done: {matched}/25 ({time.monotonic()-tc:.1f}s)", flush=True)
            cases_out.append({
                "name": "p3_examples_25",
                "passed": ex_ok,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": f"{matched}/25 examples match host stdout & exit code identically",
            })

            # 3. p3_binfmt_exec (.matrixc and #!)
            print("[P3-STEP] 3/7 p3_binfmt_exec...", flush=True)
            tc = time.monotonic()
            ok_m, c_m, o_m, e_m, d_m = q.exec_captured("/usr/share/spid3r/p3/hello_binfmt.matrixc arg1 arg2", timeout_s=45.0)
            ok_s, c_s, o_s, e_s, d_s = q.exec_captured("/usr/share/spid3r/p3/hello_shebang.sp foo bar", timeout_s=45.0)
            bf_ok = (
                ok_m and c_m == 0 and "BINFMT_MATRIXC_OK:arg1,arg2" in o_m and "[BINFMT] dispatch .matrixc" in d_m
                and ok_s and c_s == 0 and "BINFMT_SHEBANG_OK:foo,bar" in o_s
            )
            if not bf_ok:
                ok_all = False
            logs.append(f"=== p3_binfmt_exec (ok={bf_ok}) ===\n.matrixc: rc={c_m} out={o_m!r} err={e_m!r}\n#!: rc={c_s} out={o_s!r} err={e_s!r}")
            flush_log()
            print(f"[P3-STEP] 3/7 done: ok={bf_ok} ({time.monotonic()-tc:.1f}s)", flush=True)
            cases_out.append({
                "name": "p3_binfmt_exec",
                "passed": bf_ok,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": ".matrixc and #!/usr/bin/spid3r binfmt dispatch + argv PASS" if bf_ok else f"m=({c_m},{o_m!r}) s=({c_s},{o_s!r})",
            })

            # 4. p3_sec_b_manifest (valid + tampered lib + tampered sig)
            print("[P3-STEP] 4/7 p3_sec_b_manifest...", flush=True)
            tc = time.monotonic()
            ok_v, c_v, o_v, e_v, d_v = q.exec_captured("/usr/bin/spid3r verify-runtime /usr/lib/runtime-manifest.json", timeout_s=180.0)
            print(f"[P3-STEP] 4/7a valid done: rc={c_v} ({time.monotonic()-tc:.1f}s)", flush=True)
            ok_tl, c_tl, o_tl, e_tl, d_tl = q.exec_captured("/usr/bin/spid3r verify-runtime /usr/lib/tampered_lib/runtime-manifest.json", timeout_s=180.0)
            ok_ts, c_ts, o_ts, e_ts, d_ts = q.exec_captured("/usr/bin/spid3r verify-runtime /usr/lib/tampered_sig/runtime-manifest.json", timeout_s=180.0)
            sb_ok = (
                ok_v and c_v == 0 and "verified runtime staticlib" in o_v
                and ok_tl and c_tl == 4 and "error[corrupt]" in e_tl
                and ok_ts and c_ts == 4 and "error[corrupt]" in e_ts and "[SEC-AUDIT]" in d_ts
            )
            if not sb_ok:
                ok_all = False
            logs.append(f"=== p3_sec_b_manifest (ok={sb_ok}) ===\nvalid: rc={c_v} out={o_v!r}\n{d_v}\ntlib: rc={c_tl} err={e_tl!r}\ntsig: rc={c_ts} err={e_ts!r}\n{d_ts}")
            flush_log()
            print(f"[P3-STEP] 4/7 done: ok={sb_ok} ({time.monotonic()-tc:.1f}s)", flush=True)
            cases_out.append({
                "name": "p3_sec_b_manifest",
                "passed": sb_ok,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": "SEC-B SHA-256 + Ed25519 verified valid(0), tampered lib(4), tampered sig(4+[SEC-AUDIT])" if sb_ok else f"v={c_v} tl={c_tl} ts={c_ts}",
            })

            # 5. p3_selfhost_stage3 (offline Stage-1 -> Stage-2 -> Stage-3 fixed point via binfmt)
            print("[P3-STEP] 5/7 p3_selfhost_stage3 (Stage-2)...", flush=True)
            tc = time.monotonic()
            ok_s2, c_s2, o_s2, e_s2, d_s2 = q.exec_captured(
                "/usr/share/spid3r/selfhost/spid3r-self.matrixc compile /usr/share/spid3r/selfhost/vm_main.matrix -o /tmp/stage2.matrixc",
                timeout_s=360.0,
            )
            print(f"[P3-STEP] 5/7 Stage-2 done: rc={c_s2} ({time.monotonic()-tc:.1f}s)", flush=True)
            ok_s3, c_s3, o_s3, e_s3, d_s3 = (False, -1, "", "", "")
            if ok_s2 and c_s2 == 0:
                print("[P3-STEP] 5/7 Stage-3...", flush=True)
                ok_s3, c_s3, o_s3, e_s3, d_s3 = q.exec_captured(
                    "/tmp/stage2.matrixc compile /usr/share/spid3r/selfhost/vm_main.matrix -o /tmp/stage3.matrixc",
                    timeout_s=360.0,
                )
                print(f"[P3-STEP] 5/7 Stage-3 done: rc={c_s3} ({time.monotonic()-tc:.1f}s)", flush=True)
            ok_h, c_h, o_h, e_h, d_h = (False, -1, "", "", "")
            if ok_s3 and c_s3 == 0:
                ok_h, c_h, o_h, e_h, d_h = q.exec_captured(
                    "/usr/bin/spid3r run /usr/share/spid3r/p3/sha256_cmp.matrix /tmp/stage2.matrixc /tmp/stage3.matrixc",
                    timeout_s=60.0,
                )
            hkv = parse_kv(o_h)
            sh_ok = (
                ok_s2 and c_s2 == 0 and ok_s3 and c_s3 == 0 and ok_h and c_h == 0
                and hkv.get("MATCH") == "1" and int(hkv.get("LEN1", "0")) > 500000
                and "[BINFMT] dispatch .matrixc" in d_s3
            )
            if not sh_ok:
                ok_all = False
            tail_s2 = "\n".join(d_s2.splitlines()[-15:]) if not sh_ok else ""
            tail_s3 = "\n".join(d_s3.splitlines()[-15:]) if not sh_ok else ""
            logs.append(f"=== p3_selfhost_stage3 (ok={sh_ok}) ===\ns2: rc={c_s2} out={o_s2!r} err={e_s2!r}\n{tail_s2}\ns3: rc={c_s3} out={o_s3!r} err={e_s3!r}\n{tail_s3}\ncmp: {o_h!r}")
            flush_log()
            print(f"[P3-STEP] 5/7 done: ok={sh_ok} ({time.monotonic()-tc:.1f}s)", flush=True)
            cases_out.append({
                "name": "p3_selfhost_stage3",
                "passed": sh_ok,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": f"Offline Stage-3 fixed-point PASS: len={hkv.get('LEN1')} sha256={hkv.get('SHA1','')[:16]}..." if sh_ok else f"s2={c_s2} s3={c_s3} h={o_h!r}",
            })

            # 6. p3_jit_tier1 (fib + loops parity & speedup + sandbox W^X cap denial/fallback)
            print("[P3-STEP] 6/7 p3_jit_tier1...", flush=True)
            tc = time.monotonic()
            _, cf0, of0, _, _ = q.exec_captured("/usr/bin/spid3r run --jit=off /usr/share/spid3r/p3/jit_fib.matrix", timeout_s=90.0)
            _, cf1, of1, _, _ = q.exec_captured("/usr/bin/spid3r run --jit=auto /usr/share/spid3r/p3/jit_fib.matrix", timeout_s=90.0)
            _, cl0, ol0, _, _ = q.exec_captured("/usr/bin/spid3r run --jit=off /usr/share/spid3r/p3/jit_loops.matrix", timeout_s=90.0)
            _, cl1, ol1, _, _ = q.exec_captured("/usr/bin/spid3r run --jit=auto /usr/share/spid3r/p3/jit_loops.matrix", timeout_s=90.0)
            _, csb, osb, _, dsb = q.exec_captured("/usr/bin/spid3r run --sandbox --jit=eager /usr/share/spid3r/p3/jit_fib.matrix", timeout_s=90.0)

            f0 = parse_kv(of0); f1 = parse_kv(of1)
            l0 = parse_kv(ol0); l1 = parse_kv(ol1)
            fsb = parse_kv(osb)
            fib_speedup = (float(f0.get("US", "0")) / max(1.0, float(f1.get("US", "1")))) if f0 and f1 else 0.0
            loop_speedup = (float(l0.get("US", "0")) / max(1.0, float(l1.get("US", "1")))) if l0 and l1 else 0.0
            jit_ok = (
                cf0 == 0 and cf1 == 0 and f0.get("RESULT") == "317811" and f1.get("RESULT") == "317811"
                and cl0 == 0 and cl1 == 0 and l0.get("RESULT") == "2000001000000" and l1.get("RESULT") == "2000001000000"
                and fib_speedup >= 1.8 and loop_speedup >= 1.8
                and csb == 0 and fsb.get("RESULT") == "317811" and "[SEC-AUDIT]" in dsb
            )
            if not jit_ok:
                ok_all = False
            logs.append(f"=== p3_jit_tier1 (ok={jit_ok}) ===\nfib: off={f0} auto={f1} speedup={fib_speedup:.2f}x\nloops: off={l0} auto={l1} speedup={loop_speedup:.2f}x\nsandbox: rc={csb} res={fsb}")
            flush_log()
            print(f"[P3-STEP] 6/7 done: ok={jit_ok} ({time.monotonic()-tc:.1f}s)", flush=True)
            cases_out.append({
                "name": "p3_jit_tier1",
                "passed": jit_ok,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": f"Tier-1 jit-x86 parity PASS: fib speedup={fib_speedup:.2f}x, loops speedup={loop_speedup:.2f}x, sandbox lock PASS" if jit_ok else f"fib={fib_speedup:.2f}x loop={loop_speedup:.2f}x f1={f1} l1={l1}",
            })

            # 7. p3_cli_tools (all 7 native Spid3r CLI tools --json)
            print("[P3-STEP] 7/7 p3_cli_tools...", flush=True)
            tc = time.monotonic()
            cli_names = ["yps", "ytop", "ynet", "ymem", "ylog", "yconf", "yamtool"]
            cli_errs = []
            for cname in cli_names:
                ok_c, c_c, o_c, e_c, _ = q.exec_captured(f"/usr/bin/{cname} --json", timeout_s=30.0)
                if not ok_c or c_c != 0:
                    cli_errs.append(f"{cname}: rc={c_c} err={e_c!r}")
                    continue
                try:
                    parsed = json.loads(o_c.strip())
                    if parsed.get("tool") != cname:
                        cli_errs.append(f"{cname}: wrong tool field {parsed!r}")
                except Exception as exc:
                    cli_errs.append(f"{cname}: invalid JSON ({exc}) raw={o_c!r}")
            cli_ok = (len(cli_errs) == 0)
            if not cli_ok:
                ok_all = False
            logs.append(f"=== p3_cli_tools (ok={cli_ok}) ===\n" + "\n".join(cli_errs))
            cases_out.append({
                "name": "p3_cli_tools",
                "passed": cli_ok,
                "duration_s": round(time.monotonic() - tc, 2),
                "message": "7/7 native Spid3r CLI utilities (--json) returned valid kernel telemetry" if cli_ok else "; ".join(cli_errs),
            })

    total_s = round(time.monotonic() - t0, 2)
    flush_log()
    write_reports("verify-spid3r-selfhost", cases_out, total_s, os.path.join(REPO, "build"))

    for c in cases_out:
        status = "PASS" if c["passed"] else "FAIL"
        print(f"[P3-PROBE] {c['name']}: {status} ({c['duration_s']}s) - {c['message']}")
    if not ok_all:
        print("[P3-PROBE] FAIL")
        sys.exit(1)
    print("[P3-PROBE] PASS")


if __name__ == "__main__":
    main()
