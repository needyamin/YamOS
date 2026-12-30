#!/usr/bin/env python3
"""YamOS Phase 7 — Offline kdump CRC32C Validator & ELF Symbolicator.

Parses a 16 KiB `YAMKDMP1` minidump captured from a kernel crash partition
(e.g., raw `vd1` disk image), verifies its Castagnoli CRC32C checksum, and
symbolicates every captured backtrace RIP via `addr2line -f -e <elf>`.
"""
from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys

MAGIC = b"YAMKDMP1"
HDR_FMT = "<8sIII I QII QQQQQQQQQ 4Q 3Q 8Q 32s 256s II 16Q"
HDR_SIZE = struct.calcsize(HDR_FMT)


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x82F63B78
            else:
                crc >>= 1
    return crc ^ 0xFFFFFFFF


def symbolicate(elf_path: str, addr: int) -> dict:
    a2l = shutil.which("addr2line") or "addr2line"
    func, loc = "??", "??:0"
    # Return addresses after `call` to a NORETURN function point 1 byte past
    # the end of the caller; try addr first, then addr - 1 (standard debugger rule).
    for cand in (addr, addr - 1 if addr > 0 else addr):
        try:
            r = subprocess.run(
                [a2l, "-f", "-e", elf_path, f"0x{cand:x}"],
                capture_output=True, text=True, timeout=10, check=False,
            )
            lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
            f_try = lines[0] if len(lines) >= 1 else "??"
            l_try = lines[1] if len(lines) >= 2 else "??:0"
        except Exception as exc:  # noqa: BLE001
            f_try, l_try = "??", f"error:{exc}"
        if func == "??" and f_try != "??":
            func = f_try
        if l_try and not l_try.startswith("??"):
            func, loc = f_try, l_try
            break
    if ":" in loc:
        file_part, line_part = loc.rsplit(":", 1)
    else:
        file_part, line_part = loc, "0"
    return {
        "addr": f"0x{addr:016x}",
        "function": func,
        "file": file_part,
        "line": line_part,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True, help="Raw crash partition image or dump file")
    ap.add_argument("--elf", required=True, help="Unstripped YamKernel ELF with debug symbols")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args()

    raw = open(args.dump, "rb").read(16384)
    if len(raw) < HDR_SIZE:
        print(json.dumps({"ok": False, "error": "dump_too_small"}) if args.json else "FAIL: dump too small")
        return 1

    fields = struct.unpack_from(HDR_FMT, raw, 0)
    magic = fields[0]
    version = fields[1]
    header_bytes = fields[2]
    total_bytes = fields[3]
    stored_crc = fields[4]
    uptime_ms = fields[5]
    cpu_id = fields[6]
    has_frame = fields[7]
    rip = fields[10]
    task_name = fields[32].split(b"\x00", 1)[0].decode("utf-8", "replace")
    panic_msg = fields[33].split(b"\x00", 1)[0].decode("utf-8", "replace")
    bt_count = fields[34]
    klog_bytes = fields[35]
    bt_addrs = list(fields[36:36 + min(bt_count, 16)])

    if magic != MAGIC:
        print(json.dumps({"ok": False, "error": "bad_magic"}) if args.json else "FAIL: bad YAMKDMP1 magic")
        return 1
    if version != 1 or total_bytes > len(raw) or header_bytes != HDR_SIZE:
        print(json.dumps({"ok": False, "error": "bad_header", "header_bytes": header_bytes, "expected": HDR_SIZE})
              if args.json else f"FAIL: bad header (ver={version} hdr={header_bytes}/{HDR_SIZE})")
        return 1

    chk_buf = bytearray(raw[:total_bytes])
    chk_buf[20:24] = b"\x00\x00\x00\x00"
    calc_crc = crc32c(bytes(chk_buf))
    if calc_crc != stored_crc:
        err = {"ok": False, "error": "crc32c_mismatch", "stored": f"0x{stored_crc:08x}", "calc": f"0x{calc_crc:08x}"}
        print(json.dumps(err) if args.json else f"FAIL: crc32c mismatch {err}")
        return 1

    klog_raw = raw[header_bytes:header_bytes + min(klog_bytes, total_bytes - header_bytes)]
    klog_lines = [ln for ln in klog_raw.decode("utf-8", "replace").splitlines() if ln.strip()]
    frames = [symbolicate(args.elf, a) for a in bt_addrs if a]

    out = {
        "ok": True,
        "magic": magic.decode("ascii"),
        "version": version,
        "crc32c": f"0x{stored_crc:08x}",
        "uptime_ms": uptime_ms,
        "cpu_id": cpu_id,
        "has_frame": bool(has_frame),
        "rip": f"0x{rip:016x}",
        "task_name": task_name,
        "panic_msg": panic_msg,
        "frames": frames,
        "klog_lines": len(klog_lines),
        "klog_tail": klog_lines[-5:],
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"[KDUMP-SYM] OK crc32c={out['crc32c']} task={task_name} uptime_ms={uptime_ms}")
        print(f"  panic: {panic_msg}")
        for i, fr in enumerate(frames):
            print(f"  #{i:<2d} {fr['addr']} {fr['function']} ({fr['file']}:{fr['line']})")
        print(f"  klog_lines: {len(klog_lines)}")
    return 0 if frames else 1


if __name__ == "__main__":
    raise SystemExit(main())
