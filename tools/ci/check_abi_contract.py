#!/usr/bin/env python3
"""YamOS Phase 8 — 5-Year Standard / 10-Year National LTS ABI Stability Checker.

Locks and enforces append-only ABI compatibility across:
  - Kernel syscall numbers & names (`src/kernel/api/syscall.h`)
  - Exported symbols in `build/libc.so`
  - Exported symbols in `build/ld-yamos.so`
  - Exported symbols in `build/sysroot/lib/libyam_pal.a`

Usage:
  python3 tools/ci/check_abi_contract.py --generate   # snapshot configs/abi-lts-v1.lock.json
  python3 tools/ci/check_abi_contract.py              # verify against lockfile
  python3 tools/ci/check_abi_contract.py --self-test  # negative drift self-test
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_LOCK = os.path.join(REPO, "configs", "abi-lts-v1.lock.json")


def parse_syscalls(syscall_h_path: str) -> dict[str, int]:
    txt = open(syscall_h_path, "r", encoding="utf-8", errors="replace").read()
    defs = {}
    for name, val in re.findall(r"#define\s+(SYS_[A-Z0-9_]+)\s+(\d+)", txt):
        if name == "SYS_MAX":
            continue
        defs[name] = int(val)
    return dict(sorted(defs.items(), key=lambda kv: kv[1]))


def parse_nm_symbols(bin_path: str, dynamic: bool) -> list[str]:
    if not os.path.isfile(bin_path):
        return []
    cmd = ["nm", "--defined-only"]
    if dynamic:
        cmd.append("-D")
    cmd.append(bin_path)
    r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    syms: set[str] = set()
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        sym_type, sym_name = parts[-2], parts[-1]
        if sym_type in ("T", "D", "R", "B", "W", "V", "G", "S", "i", "I"):
            if not sym_name.startswith("__bss_") and not sym_name.startswith("_edata"):
                syms.add(sym_name)
    return sorted(syms)


def build_snapshot() -> dict:
    sc_h = os.path.join(REPO, "src", "kernel", "api", "syscall.h")
    libc_p = os.path.join(REPO, "build", "libc.so")
    ldso_p = os.path.join(REPO, "build", "ld-yamos.so")
    pal_p = os.path.join(REPO, "build", "sysroot", "lib", "libyam_pal.a")
    return {
        "schema": "yamos-abi-lts-v1",
        "standard_support_years": 5,
        "national_lts_support_years": 10,
        "policy": "append-only; existing syscall numbers and exported symbols MUST NOT be removed or renumbered",
        "syscalls": parse_syscalls(sc_h),
        "libraries": {
            "libc.so": parse_nm_symbols(libc_p, dynamic=True) or parse_nm_symbols(libc_p, dynamic=False),
            "ld-yamos.so": parse_nm_symbols(ldso_p, dynamic=True) or parse_nm_symbols(ldso_p, dynamic=False),
            "libyam_pal.a": parse_nm_symbols(pal_p, dynamic=False),
        },
    }


def verify_abi(lock: dict, current: dict) -> list[str]:
    errs: list[str] = []
    # 1. Syscall numbers & names must be strictly preserved (new higher numbers allowed)
    l_sc = lock.get("syscalls", {})
    c_sc = current.get("syscalls", {})
    for name, num in l_sc.items():
        if name not in c_sc:
            errs.append(f"syscall removed: {name} (was {num})")
        elif c_sc[name] != num:
            errs.append(f"syscall renumbered: {name} ({num} -> {c_sc[name]})")

    # 2. Exported library symbols must remain present (additive additions allowed)
    l_libs = lock.get("libraries", {})
    c_libs = current.get("libraries", {})
    for lib_name, req_syms in l_libs.items():
        if not req_syms:
            continue
        got_syms = set(c_libs.get(lib_name, []))
        if not got_syms:
            errs.append(f"library missing or has zero symbols: {lib_name}")
            continue
        for s in req_syms:
            if s not in got_syms:
                errs.append(f"symbol removed from {lib_name}: {s}")
    return errs


def self_test() -> int:
    base = {
        "syscalls": {"SYS_READ": 0, "SYS_WRITE": 1},
        "libraries": {"libc.so": ["malloc", "printf"], "ld-yamos.so": ["_start"], "libyam_pal.a": ["yam_pal_exit"]},
    }
    # Positive: append-only addition passes
    ok_cur = {
        "syscalls": {"SYS_READ": 0, "SYS_WRITE": 1, "SYS_NEW_EXT": 2},
        "libraries": {"libc.so": ["malloc", "printf", "calloc"], "ld-yamos.so": ["_start"], "libyam_pal.a": ["yam_pal_exit"]},
    }
    assert verify_abi(base, ok_cur) == [], "append-only change should pass"
    # Negative 1: renumbered syscall caught
    bad_sc = {"syscalls": {"SYS_READ": 0, "SYS_WRITE": 99}, "libraries": base["libraries"]}
    assert any("renumbered" in e for e in verify_abi(base, bad_sc)), "renumbered syscall must fail"
    # Negative 2: removed libc symbol caught
    bad_lib = {"syscalls": base["syscalls"], "libraries": {"libc.so": ["malloc"], "ld-yamos.so": ["_start"], "libyam_pal.a": ["yam_pal_exit"]}}
    assert any("symbol removed from libc.so: printf" in e for e in verify_abi(base, bad_lib)), "removed symbol must fail"
    print("[ABI] SELF-TEST PASS (append-only allowed, renumber & symbol removal rejected)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--lock", default=DEFAULT_LOCK)
    args = ap.parse_args()

    if args.self_test:
        return self_test()
    if args.generate:
        snap = build_snapshot()
        os.makedirs(os.path.dirname(args.lock), exist_ok=True)
        with open(args.lock, "w", encoding="utf-8") as f:
            json.dump(snap, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"[ABI] LOCK GENERATED {args.lock} (syscalls={len(snap['syscalls'])} "
              f"libc={len(snap['libraries']['libc.so'])} "
              f"ldso={len(snap['libraries']['ld-yamos.so'])} "
              f"pal={len(snap['libraries']['libyam_pal.a'])})")
        return 0

    if not os.path.isfile(args.lock):
        print(f"[ABI] FAIL: lockfile missing: {args.lock}", file=sys.stderr)
        return 1
    lock = json.load(open(args.lock, "r", encoding="utf-8"))
    cur = build_snapshot()
    errs = verify_abi(lock, cur)
    if errs:
        print(f"[ABI] FAIL: {len(errs)} compatibility violation(s):", file=sys.stderr)
        for e in errs[:25]:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"[ABI] PASS: 5y/10y LTS ABI intact (syscalls={len(lock['syscalls'])} "
          f"libc={len(lock['libraries']['libc.so'])} "
          f"ldso={len(lock['libraries']['ld-yamos.so'])} "
          f"pal={len(lock['libraries']['libyam_pal.a'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
