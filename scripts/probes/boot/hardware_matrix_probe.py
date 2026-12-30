#!/usr/bin/env python3
"""Phase 5 multi-cell QEMU hardware verification matrix (`make verify-matrix`).

Boots the YamOS ISO across a deterministic matrix covering:

  * firmware: BIOS (Limine BIOS) and UEFI (OVMF)
  * SMP: 1, 2, 4 and 8 vCPUs
  * RAM: 384 MiB low-RAM and 2 GiB profiles
  * block: virtio-blk (vd0), virtio-scsi (sd0), NVMe (nvme0n1)
  * NIC: virtio-net and e1000

For each cell the probe waits for userspace boot, then verifies the boot log
reports the requested CPU count, the kernel reports a matching MemTotal via
/proc/meminfo, the expected block device is registered, the expected NIC is
bound and leased a DHCP address, /proc/services is readable, and the log is
free of PANIC / Kernel EXCEPTION / LOCKDEP / [ FAIL ] markers.

Writes build/matrix_report.json and prints a summary line:
    [MATRIX] RESULT: N/M cells passed in Xs
"""
from __future__ import annotations

import argparse
import codecs
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

FIRMWARES = ["bios", "uefi"]
# (block key, expected device name, expected block kind)
BLOCKS = [
    ("virtio-blk", "vd0", "virtio"),
    ("virtio-scsi", "sd0", "scsi"),
    ("nvme", "nvme0n1", "nvme"),
]
# (nic key, qemu device spec)
NICS = [
    ("virtio-net", "virtio-net-pci,netdev=net0,mq=on,vectors=8"),
    ("e1000", "e1000,netdev=net0"),
]
SMP_CYCLE = [1, 2, 4, 8, 2, 4]
RAM_CYCLE = ["384M", "2G", "384M", "2G", "2G", "384M"]


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def find_ovmf() -> str | None:
    env = os.environ.get("OVMF_CODE", "")
    candidates = [env] if env else []
    candidates += [
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        "/usr/share/edk2-ovmf/x64/OVMF_CODE.fd",
        "/usr/share/qemu/OVMF.fd",
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def build_cells() -> list[dict]:
    cells: list[dict] = []
    for fw in FIRMWARES:
        idx = 0
        for block, dev, kind in BLOCKS:
            for nic, nic_dev in NICS:
                smp = SMP_CYCLE[idx % len(SMP_CYCLE)]
                ram = RAM_CYCLE[idx % len(RAM_CYCLE)]
                name = f"{fw}-{block}-{nic}-smp{smp}-{ram.lower()}"
                cells.append({
                    "name": name,
                    "firmware": fw,
                    "smp": smp,
                    "ram": ram,
                    "ram_mb": int(ram[:-1]) if ram.endswith("M") else int(ram[:-1]) * 1024,
                    "block": block,
                    "block_dev": dev,
                    "block_kind": kind,
                    "nic": nic,
                    "nic_dev": nic_dev,
                })
                idx += 1
    return cells


def find_ovmf_vars(code_path: str) -> str | None:
    """Find the writable NVRAM template paired with an OVMF_CODE.fd build."""
    d = os.path.dirname(code_path)
    for name in ("OVMF_VARS.fd", "OVMF_VARS_4M.fd"):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p
    return None


def qemu_args_for_cell(
    cell: dict, iso: str, disk: str, nvme: str, sock: str, ovmf: str | None,
    dry_run: bool = False,
) -> list[str]:
    args = ["qemu-system-x86_64", "-machine", "q35", "-cdrom", iso]
    if cell["firmware"] == "uefi":
        assert ovmf, "OVMF firmware path required for UEFI cells"
        vars_src = find_ovmf_vars(ovmf)
        if vars_src and "OVMF_CODE" in os.path.basename(ovmf):
            # OVMF_CODE is code-only; boot it with a per-cell writable copy of
            # the matching VARS template via pflash (never mutate system files).
            if dry_run:
                vars_path = "<OVMF_VARS.fd>"
            else:
                vars_path = os.path.join(
                    os.path.dirname(os.path.abspath(disk)), f"ovmf_vars_{cell['name']}.fd"
                )
                os.makedirs(os.path.dirname(vars_path), exist_ok=True)
                shutil.copyfile(vars_src, vars_path)
            args += [
                "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
                "-drive", f"if=pflash,format=raw,file={vars_path}",
            ]
        else:
            args += ["-bios", ovmf]
    if cell["block"] == "virtio-blk":
        args += [
            "-drive", f"file={disk},format=raw,if=none,id=blk0,snapshot=on",
            "-device", "virtio-blk-pci,drive=blk0",
        ]
    elif cell["block"] == "virtio-scsi":
        args += [
            "-device", "virtio-scsi-pci,id=scsi0",
            "-drive", f"file={disk},format=raw,if=none,id=blk0,snapshot=on",
            "-device", "scsi-hd,drive=blk0,bus=scsi0.0",
        ]
    else:
        args += [
            "-drive", f"file={nvme},format=raw,if=none,id=blk0,snapshot=on",
            "-device", "nvme,drive=blk0,serial=yammatrix",
        ]
    args += [
        "-netdev", "user,id=net0",
        "-device", cell["nic_dev"],
        "-m", cell["ram"],
        "-smp", str(cell["smp"]),
        "-nographic",
        "-serial", f"unix:{sock},server,nowait",
        "-boot", "d",
        "-no-reboot",
        "-no-shutdown",
    ]
    return args


class SerialVM:
    """Minimal serial-socket QEMU driver shared by verify_matrix / fuzz_probe."""

    def __init__(self, qemu_args: list[str], sock_path: str, log_path: str):
        self.qemu_args = qemu_args
        self.sock_path = sock_path
        self.log_path = log_path
        self.proc: subprocess.Popen | None = None
        self.sock: socket.socket | None = None
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.text = ""
        self._log_fp = None

    def __enter__(self) -> "SerialVM":
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), exist_ok=True)
        self.proc = subprocess.Popen(
            self.qemu_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 20.0
        while not os.path.exists(self.sock_path):
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.stderr else ""
                raise RuntimeError(f"QEMU exited early rc={self.proc.returncode}: {err[:400]}")
            if time.monotonic() > deadline:
                raise TimeoutError("QEMU serial socket did not appear")
            time.sleep(0.05)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.sock_path)
        self.sock.setblocking(False)
        self._log_fp = open(self.log_path, "w", encoding="utf-8", errors="replace", buffering=1)
        return self

    def close(self) -> None:
        if self._log_fp:
            try:
                self._log_fp.flush()
                self._log_fp.close()
            except OSError:
                pass
            self._log_fp = None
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

    def __exit__(self, exc_type, exc, tb) -> None:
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
        if self._log_fp:
            self._log_fp.write(strip_ansi(decoded))
            self._log_fp.flush()
        return decoded

    def snapshot(self) -> str:
        return strip_ansi(self.text)

    def wait_for(self, marker: str, timeout_s: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            self.pump_once(0.1)
            if marker in self.snapshot():
                return True
        return False

    def wait_boot(self, timeout_s: float = 180.0) -> bool:
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        seen_at: float | None = None
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            clean = self.snapshot()
            if ("for commands." in clean and
                    "System ready -" in clean and
                    "Clock probe PASS" in clean):
                if seen_at is None:
                    seen_at = time.monotonic()
                if (time.monotonic() - last_rx) >= 0.8 or (time.monotonic() - seen_at) >= 3.0:
                    return True
            if self.proc and self.proc.poll() is not None:
                return False
        return False

    def run_cmd(self, cmd: str, wait_marker: str = "", timeout_s: float = 45.0) -> str:
        start_idx = len(self.text)
        assert self.sock is not None
        self.sock.sendall((cmd + "\r").encode())
        deadline = time.monotonic() + timeout_s
        last_rx = time.monotonic()
        saw_at: float | None = time.monotonic() if not wait_marker else None
        while time.monotonic() < deadline:
            if self.pump_once(0.1):
                last_rx = time.monotonic()
            chunk = strip_ansi(self.text[start_idx:])
            if wait_marker and saw_at is None and wait_marker in chunk:
                saw_at = time.monotonic()
            if saw_at is not None and (
                (time.monotonic() - last_rx) >= 0.7 or (time.monotonic() - saw_at) >= 2.0
            ):
                break
        return strip_ansi(self.text[start_idx:])


def clean_log(text: str) -> tuple[bool, str]:
    bad = [m for m in ("PANIC", "Kernel EXCEPTION", "[LOCKDEP]", "[ FAIL ]") if m in text]
    return (len(bad) == 0), ",".join(bad)


def parse_memtotal_kb(text: str) -> int | None:
    m = re.search(r"MemTotal:\s*(\d+)\s*kB", text)
    return int(m.group(1)) if m else None


def run_cell(cell: dict, args, ovmf: str | None) -> dict:
    t0 = time.monotonic()
    sock = f"/tmp/yamos_matrix_{os.getpid()}_{cell['name']}.sock"
    log_path = os.path.join(args.report_dir, f"matrix_{cell['name']}.log")
    qargs = qemu_args_for_cell(cell, args.iso, args.disk, args.nvme, sock, ovmf)
    detail_parts: list[str] = []
    checks = {
        "boot": False, "smp": False, "ram": False, "storage": False,
        "network": False, "services": False, "clean": False,
    }
    try:
        with SerialVM(qargs, sock, log_path) as vm:
            boot_ok = vm.wait_boot(args.boot_timeout)
            checks["boot"] = boot_ok
            if boot_ok:
                vm.wait_for("dhcpd: leased", 30.0)
                mem_out = vm.run_cmd("cat /proc/meminfo", wait_marker="MemTotal:", timeout_s=20.0)
                svc_out = vm.run_cmd("cat /proc/services", wait_marker="# name state", timeout_s=20.0)
                log = vm.snapshot()
                smp = cell["smp"]
                checks["smp"] = (
                    f"Limine detected {smp} CPUs" in log and
                    f"{smp}/{smp} CPU(s) online" in log
                )
                total_kb = parse_memtotal_kb(mem_out)
                nominal_kb = cell["ram_mb"] * 1024
                # Low-RAM 384 MiB live-ISO cells reserve ~196 MiB for 79 Limine
                # boot modules (~157 MiB), kernel BSS (~16 MiB), and firmware
                # overhead, leaving ~185 MiB usable. Keep strict 0.55 floor for >=512 MiB.
                min_ratio = 0.42 if cell["ram_mb"] <= 384 else 0.55
                checks["ram"] = (
                    total_kb is not None and
                    int(nominal_kb * min_ratio) <= total_kb <= int(nominal_kb * 1.05)
                )
                checks["storage"] = (
                    f"[BLOCK] registered {cell['block_dev']} kind={cell['block_kind']}" in log
                )
                checks["network"] = (
                    f"[NET] nic bound: {cell['nic']}" in log and "dhcpd: leased" in log
                )
                checks["services"] = (
                    "# name state" in svc_out and
                    ("running" in svc_out or "ready" in svc_out)
                )
                ok_clean, bad = clean_log(log)
                checks["clean"] = ok_clean
                detail_parts.append(f"mem_kb={total_kb}")
                if bad:
                    detail_parts.append(f"bad={bad}")
            else:
                detail_parts.append("boot timeout")
    except Exception as exc:  # noqa: BLE001
        detail_parts.append(f"exception: {exc}")

    passed = all(checks.values())
    detail_parts.append(" ".join(f"{k}={'ok' if v else 'FAIL'}" for k, v in checks.items()))
    return {
        "name": cell["name"],
        "firmware": cell["firmware"],
        "smp": cell["smp"],
        "ram": cell["ram"],
        "block": cell["block"],
        "nic": cell["nic"],
        "passed": passed,
        "detail": " ".join(detail_parts),
        "duration_s": round(time.monotonic() - t0, 2),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="YamOS multi-cell QEMU hardware matrix")
    ap.add_argument("--iso", default=os.path.join(REPO, "build/yamkernel.iso"))
    ap.add_argument("--disk", default=os.path.join(REPO, "build/yamos-fat32.disk"))
    ap.add_argument("--nvme", default=os.path.join(REPO, "build/matrix_nvme.disk"))
    ap.add_argument("--report-dir", default=os.path.join(REPO, "build"))
    ap.add_argument("--cells", default="", help="comma-separated cell names, firmware (bios/uefi), or 'all'")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="print QEMU commands without booting")
    ap.add_argument("--boot-timeout", type=float, default=180.0)
    args = ap.parse_args()

    all_cells = build_cells()
    if args.list:
        for c in all_cells:
            print(f"{c['name']:44s} fw={c['firmware']:4s} smp={c['smp']} ram={c['ram']:4s} "
                  f"block={c['block']:11s} nic={c['nic']}")
        return 0

    selected = all_cells
    if args.cells and args.cells != "all":
        wanted = [s.strip() for s in args.cells.split(",") if s.strip()]
        selected = [
            c for c in all_cells
            if c["name"] in wanted or c["firmware"] in wanted or c["block"] in wanted or c["nic"] in wanted
        ]
        if not selected:
            print(f"[MATRIX] ERROR: no cells matched '{args.cells}'", file=sys.stderr)
            return 2

    ovmf = find_ovmf()
    if args.dry_run:
        for c in selected:
            sock = f"/tmp/yamos_matrix_dryrun_{c['name']}.sock"
            qargs = qemu_args_for_cell(
                c, args.iso, args.disk, args.nvme, sock, ovmf or "<OVMF_CODE.fd>", dry_run=True
            )
            print(f"[MATRIX] dry-run {c['name']}: {' '.join(qargs)}")
        return 0

    if not os.path.isfile(args.iso):
        print(f"[MATRIX] ERROR: ISO not found: {args.iso}", file=sys.stderr)
        return 2
    if not os.path.isfile(args.disk):
        print(f"[MATRIX] ERROR: disk image not found: {args.disk}", file=sys.stderr)
        return 2
    if any(c["firmware"] == "uefi" for c in selected) and not ovmf:
        print(
            "[MATRIX] ERROR: OVMF firmware not found (install 'ovmf' or set OVMF_CODE=/path/to/OVMF_CODE.fd)",
            file=sys.stderr,
        )
        return 2
    if any(c["block"] == "nvme" for c in selected) and not os.path.isfile(args.nvme):
        os.makedirs(os.path.dirname(os.path.abspath(args.nvme)), exist_ok=True)
        with open(args.nvme, "wb") as f:
            f.truncate(64 * 1024 * 1024)

    os.makedirs(args.report_dir, exist_ok=True)
    t0 = time.monotonic()
    results: list[dict] = []
    for c in selected:
        print(f"[MATRIX] running {c['name']} ...", flush=True)
        r = run_cell(c, args, ovmf)
        results.append(r)
        print(
            f"[MATRIX] {r['name']}: {'PASS' if r['passed'] else 'FAIL'} "
            f"({r['duration_s']}s) {r['detail']}",
            flush=True,
        )

    dur = round(time.monotonic() - t0, 2)
    passed = sum(1 for r in results if r["passed"])
    payload = {
        "suite": "verify-matrix",
        "passed": passed,
        "total": len(results),
        "failures": len(results) - passed,
        "duration_s": dur,
        "cells": results,
    }
    report_path = os.path.join(args.report_dir, "matrix_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\n[MATRIX] RESULT: {passed}/{len(results)} cells passed in {dur}s")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
