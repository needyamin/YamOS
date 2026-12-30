#!/usr/bin/env python3
"""
YamOS Exit Gate Automated QEMU Verification (`make verify-net-scale`)

Boots YamOS and runs `/bin/test-net-scale` to verify:
  1. t1 IPv6/ICMPv6/NDP/SLAAC/DHCPv6/DNS-AAAA + AF_INET6 UDP/TCP loopback I/O.
  2. t2 802.1Q VLAN sub-interfaces, tagged ARP roundtrip + unknown-VID drop.
  3. t3 WireGuard wg0 (Noise_IK, X25519, BLAKE2s, ChaCha20-Poly1305, anti-replay).
  4. t4 Pluggable TCP congestion control + integer BBRv2 pacing (per-socket).
  5. t5 QUIC v1/HTTP/3 transport + capability-sandboxed Wasm worker.
  6. t6 /proc/metrics histograms + trace ring, LA57 detection, NUMA SRAT/SLIT + PMM.
Also boots QEMU with `-cpu max,la57=on` (LA57 capable) and with two NUMA nodes
(`-numa node,...,memdev=...`) to verify scale/hardware-path sign-off.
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
        self.proc = subprocess.Popen(self.qemu_args, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        deadline = time.monotonic() + 20.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err}")
            if time.monotonic() > deadline:
                raise TimeoutError("QEMU serial socket did not appear")
            time.sleep(0.05)
        deadline = time.monotonic() + 10.0
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(self.sock_path)
                break
            except OSError:
                if self.sock:
                    try:
                        self.sock.close()
                    except OSError:
                        pass
                    self.sock = None
                if self.proc.poll() is not None:
                    err = self.proc.stderr.read().decode("utf-8", "replace")
                    raise RuntimeError(f"QEMU exited rc={self.proc.returncode}: {err}")
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        self.sock.setblocking(False)
        return self

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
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

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def pump_once(self, timeout_s: float = 0.05) -> str:
        if not self.sock:
            return ""
        r, _, _ = select.select([self.sock], [], [], timeout_s)
        if not r:
            return ""
        try:
            chunk = self.sock.recv(65536)
        except (BlockingIOError, ConnectionResetError, OSError):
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
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            clean = strip_ansi(self.text)
            if ("for commands." in clean and
                "Clock probe PASS" in clean and
                "System ready -" in clean and
                (time.monotonic() - last_rx) >= 0.8):
                return True
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 120.0) -> str:
        start_idx = len(self.text)
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_marker = not wait_marker
        while time.monotonic() < deadline:
            got = self.pump_once(0.1)
            if got:
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start_idx:])
            if wait_marker and wait_marker in chunk:
                saw_marker = True
            if saw_marker and (time.monotonic() - last_rx) >= 0.6:
                break
        return strip_ansi(self.text[start_idx:])


def marker_line(text: str, name: str) -> str:
    for ln in text.splitlines():
        if f"P9_{name} " in ln:
            return ln.strip()
    return "missing"


def marker_pass(text: str, name: str) -> bool:
    ln = marker_line(text, name)
    return " PASS" in ln


def parse_kv(text: str, name: str) -> dict:
    ln = marker_line(text, name)
    out = {}
    for tok in ln.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            try:
                out[k] = int(v)
            except ValueError:
                out[k] = v
    return out


def qemu_base(args) -> list[str]:
    return [
        "qemu-system-x86_64",
        "-M", "q35",
        "-cdrom", args.iso,
        "-drive", f"file={args.disk},format=raw,if=none,id=root",
        "-device", "virtio-blk-pci,drive=root",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-display", "none",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]


def run_one(label: str, extra: list[str], args, checks, record, markers: bool = True):
    sock_path = f"/tmp/yamos-p9gate-{label}-{os.getpid()}.sock"
    qargs = qemu_base(args) + extra + ["-serial", f"unix:{sock_path},server=on,wait=off"]
    out = ""
    full = ""
    try:
        with SerialVM(qargs, sock_path) as vm:
            booted = vm.wait_boot(timeout_s=120.0)
            record(f"boot_{label}", booted, "boot complete" if booted else "boot timeout")
            if booted:
                out = vm.run_cmd("run /bin/test-net-scale", wait_marker="P9_GATE ",
                                 timeout_s=90.0)
            full = strip_ansi(vm.text)
    except Exception as exc:  # noqa: BLE001
        record(f"boot_{label}", False, f"exception: {exc}")
        return out, full
    return out, full


def run(args) -> int:
    t0 = time.monotonic()
    checks = []
    fail = 0

    def record(name: str, ok: bool, detail: str):
        nonlocal fail
        status = "PASS" if ok else "FAIL"
        if not ok:
            fail += 1
        checks.append({"name": name, "passed": ok, "detail": detail[:240]})
        print(f"[P9-GATE] {name}: {status} ({detail})")

    # ---- Boot 1: default QEMU CPU (LA57 off), full t1..t6 suite ----
    if args.only in ("all", "default"):
        out1, full1 = run_one("default", ["-m", "512M", "-smp", "4"], args, checks, record)
        if not marker_pass(out1, "GATE"):
            print("=== DEFAULT RUN TAIL ===")
            print(out1[-4000:] if out1 else full1[-4000:])
        for name in ("IPV6", "IPV6_UDP", "IPV6_TCP", "VLAN", "WG", "TCP_CC",
                     "T5_QUIC_H3_WASM", "T6_METRICS"):
            record(f"default_{name.lower()}", marker_pass(out1, name), marker_line(out1, name))
        record("default_suite", marker_pass(out1, "GATE"), marker_line(out1, "GATE"))
        kv1 = parse_kv(out1, "T6_METRICS")
        record("default_la57_not_capable", kv1.get("cap") == 0,
               f"cap={kv1.get('cap')} act={kv1.get('act')}")
        faults1 = sum(full1.count(bad) for bad in
                      ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]"))
        record("default_zero_kernel_faults", faults1 == 0, f"faults={faults1}")

    # ---- Boot 2: LA57-capable CPU (-cpu max,la57=on) ----
    if args.only in ("all", "la57on"):
        out2, full2 = run_one("la57on",
                              ["-m", "512M", "-smp", "2", "-cpu", "max,la57=on"],
                              args, checks, record)
        if not marker_pass(out2, "GATE"):
            print("=== LA57 RUN TAIL ===")
            print(out2[-3000:] if out2 else full2[-3000:])
        kv2 = parse_kv(out2, "T6_METRICS")
        record("la57_on_capable", kv2.get("cap") == 1 and marker_pass(out2, "T6_METRICS"),
               marker_line(out2, "T6_METRICS"))
        record("la57_on_suite", marker_pass(out2, "GATE"), marker_line(out2, "GATE"))
        faults2 = sum(full2.count(bad) for bad in
                      ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]"))
        record("la57_on_zero_kernel_faults", faults2 == 0, f"faults={faults2}")

    # ---- Boot 3: two NUMA nodes with SRAT/SLIT ----
    if args.only in ("all", "numa"):
        numa_extra = [
            # ~158 MiB of Limine boot modules load at the top of RAM into node 1, so each
            # node needs 512 MiB to leave free pages on both nodes after service boot.
            "-m", "1024M", "-smp", "4",
            "-object", "memory-backend-ram,size=512M,id=m0",
            "-object", "memory-backend-ram,size=512M,id=m1",
            "-numa", "node,nodeid=0,cpus=0-1,memdev=m0",
            "-numa", "node,nodeid=1,cpus=2-3,memdev=m1",
            # QEMU 8.2 only emits the SLIT table when explicit node distances exist.
            "-numa", "dist,src=0,dst=1,val=20",
            "-numa", "dist,src=1,dst=0,val=20",
        ]
        out3, full3 = run_one("numa", numa_extra, args, checks, record)
        if not marker_pass(out3, "GATE"):
            print("=== NUMA RUN TAIL ===")
            print(out3[-3000:] if out3 else full3[-3000:])
        kv3 = parse_kv(out3, "T6_METRICS")
        record("numa_two_nodes_srat_slit",
               kv3.get("nodes") == 2 and kv3.get("srat") == 1 and kv3.get("slit") == 1 and
               kv3.get("ok") == 2,
               marker_line(out3, "T6_METRICS"))
        record("numa_suite", marker_pass(out3, "GATE"), marker_line(out3, "GATE"))
        faults3 = sum(full3.count(bad) for bad in
                      ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]"))
        record("numa_zero_kernel_faults", faults3 == 0, f"faults={faults3}")

    dt = time.monotonic() - t0
    write_reports("verify-net-scale", checks, dt, os.path.join(REPO, "build"))
    total = len(checks)
    print(f"[P9-GATE] RESULT: {total - fail}/{total} passed in {dt:.1f}s")
    if fail:
        print(f"[P9-GATE] FAIL ({fail} failing check(s))")
        return 1
    print("[P9-GATE] PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS dual-stack networking and scale gate")
    ap.add_argument("--iso", default="build/yamos.iso")
    ap.add_argument("--disk", default="build/yamos-fat32.disk")
    ap.add_argument("--only", default="all", choices=["all", "default", "la57on", "numa"])
    args = ap.parse_args()
    if not os.path.exists(args.iso):
        print(f"[P9-GATE] ISO not found: {args.iso}", file=sys.stderr)
        return 1
    if not os.path.exists(args.disk):
        print(f"[P9-GATE] disk image not found: {args.disk}", file=sys.stderr)
        return 1
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
