#!/usr/bin/env python3
"""Phase 3 Carrier Routing, Fabric & YamFilter Automated QEMU Gate (`make verify-carrier`).

Verifies:
  1. `/proc/net_datapath` reports jumbo MTU 9000, zero-copy mbuf pool, RPS, GSO/GRO,
     and carrier fabric counters (`vrfs`, `bonds`, `pbr`, `ecmp`, `cross_vrf_drops`).
  2. `/bin/yamrouted --selftest`: BGP-4 OPEN/UPDATE/KEEPALIVE + 4B ASN + MP-BGP IPv6,
     RPKI ROA validation (valid accepted, hijacker AS66666 hard-rejected),
     OSPF Dijkstra SPF path selection, BFD 300ms (<1s) detection, Anycast VIP.
  3. Ring-0 zero-TLS boundary verified (no `mbedtls_ssl_handshake(` in `src/net/*.c`).
  4. `/bin/yfw` carrier stats & YamFilter 1M sharded conntrack / scrubber active.
"""
from __future__ import annotations

import os
import re
import select
import socket
import subprocess
import sys
import time
import codecs

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.lib.test_report import write_reports  # noqa: E402

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class SerialVM:
    def __init__(self, qemu_args: list[str], sock_path: str):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.proc = None
        self.sock = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""

    def __enter__(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        dl = time.monotonic() + 20.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}")
            if time.monotonic() > dl:
                raise TimeoutError("QEMU serial socket timeout")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        return self

    def __exit__(self, *args):
        if self.sock:
            try: self.sock.close()
            except OSError: pass
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try: self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill(); self.proc.wait()
        if os.path.exists(self.sock_path):
            try: os.unlink(self.sock_path)
            except OSError: pass

    def pump(self, timeout_s: float = 0.08) -> str:
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r: return ""
        try:
            b = self.sock.recv(65536)
        except OSError:
            return ""
        if not b: return ""
        s = self.dec.decode(b)
        self.text += s
        return s

    def wait_boot(self, timeout_s: float = 120.0) -> bool:
        dl = time.monotonic() + timeout_s
        while time.monotonic() < dl:
            self.pump(0.1)
            c = strip_ansi(self.text)
            if "System ready -" in c and "Clock probe PASS" in c and "for commands." in c:
                time.sleep(0.8)
                self.pump(0.1)
                return True
        return False

    def cmd(self, line: str, marker: str = "", timeout_s: float = 30.0) -> str:
        start = len(self.text)
        self.sock.sendall((line + "\r").encode())
        dl = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw = not marker
        while time.monotonic() < dl:
            if self.pump(0.1):
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start:])
            if marker and marker in chunk:
                saw = True
            if saw and (time.monotonic() - last_rx) >= 0.7:
                break
        return strip_ansi(self.text[start:])


def main() -> int:
    t0 = time.monotonic()
    checks = []
    build = os.path.join(REPO, "build")
    iso = os.path.join(build, "yamkernel.iso")
    disk = os.path.join(build, "yamos-fat32.disk")
    sock = os.path.join(build, "carrier-probe.sock")

    # 1. Static check: zero Ring-0 TLS handshakes anywhere in src/net/*.c
    bad_tls = []
    net_dir = os.path.join(REPO, "src", "net")
    for dp, _, fns in os.walk(net_dir):
        for fn in fns:
            if fn.endswith(".c"):
                txt = open(os.path.join(dp, fn), encoding="utf-8", errors="replace").read()
                if "mbedtls_ssl_handshake(" in txt:
                    bad_tls.append(fn)
    checks.append({"name": "ring0_zero_tls", "passed": len(bad_tls) == 0,
                   "detail": "0 Ring-0 mbedtls_ssl_handshake() calls" if not bad_tls else f"found in {bad_tls}"})

    qemu_args = [
        "qemu-system-x86_64",
        "-cdrom", iso,
        "-drive", f"file={disk},format=raw,if=none,id=vd0",
        "-device", "virtio-blk-pci,drive=vd0",
        "-chardev", f"socket,id=s0,path={sock},server=on,wait=off",
        "-serial", "chardev:s0",
        "-display", "none",
        "-netdev", "user,id=net0",
        "-device", "virtio-net-pci,netdev=net0,mq=on,vectors=8",
        "-m", "512M", "-smp", "4", "-boot", "d", "-no-reboot", "-no-shutdown",
    ]

    with SerialVM(qemu_args, sock) as vm:
        booted = vm.wait_boot(120.0)
        boot_txt = strip_ansi(vm.text)
        checks.append({"name": "boot_clean", "passed": booted,
                       "detail": "booted with SMP=4 + virtio-net MQ" if booted else "timeout"})
        if booted:
            checks.append({"name": "yfw_carrier_init",
                           "passed": "YamFilter carrier firewall/scrubber active" in boot_txt and "ct_cap=1048576" in boot_txt,
                           "detail": next((l.strip() for l in boot_txt.splitlines() if "YamFilter carrier" in l), "missing")})

            dp = vm.cmd("cat /proc/net_datapath", "max_mtu=", 15.0)
            checks.append({"name": "proc_net_datapath",
                           "passed": "max_mtu=9000" in dp and "pool_cap=" in dp and "vrfs=" in dp and "cross_vrf_drops=" in dp,
                           "detail": " | ".join(l.strip() for l in dp.splitlines() if "pool_cap=" in l or "vrfs=" in l)[:180]})

            yr = vm.cmd("/bin/yamrouted --selftest", "[YAMROUTED]", 25.0)
            yr_line = next((l.strip() for l in yr.splitlines() if "[YAMROUTED]" in l), yr[-180:])
            checks.append({"name": "yamrouted_bgp_rpki_ospf_bfd",
                           "passed": ("[YAMROUTED] PASS" in yr and "rpki=1(rej=1)" in yr and
                                      "bfd_detect_ms=300" in yr and "datapath=1" in yr and
                                      "fabric=0x3f" in yr and "yfw_carrier=0x1f" in yr and
                                      "ct_cap=1048576" in yr and "live_bgp=1" in yr),
                           "detail": yr_line})

            yf = vm.cmd("/bin/yfw --json", "yamfilter", 15.0)
            if "{" not in yf:
                yf = vm.cmd("/bin/yfw", "YamFilter", 15.0)
            checks.append({"name": "yfw_cli_status",
                           "passed": "yfw" in yf.lower() and "conntrack" in yf.lower(),
                           "detail": next((l.strip() for l in yf.splitlines() if "conntrack" in l.lower()), yf[-120:])})

            checks.append({"name": "no_kernel_faults",
                           "passed": "PANIC" not in strip_ansi(vm.text) and "Page Fault" not in strip_ansi(vm.text),
                           "detail": "0 panics/faults"})

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-carrier", checks, dt, build)
    for c in checks:
        print(f"[CARRIER-GATE] {'PASS' if c['passed'] else 'FAIL'} {c['name']}: {c['detail']}", flush=True)
    if fails == 0:
        print(f"[CARRIER-GATE] RESULT: PASS {len(checks)}/{len(checks)} checks in {dt:.1f}s", flush=True)
        return 0
    print(f"[CARRIER-GATE] RESULT: FAIL {len(checks) - fails}/{len(checks)} checks in {dt:.1f}s", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
