#!/usr/bin/env python3
"""Compiler static analysis (`-fanalyzer`) gate for YamOS kernel sources.

Compiles every Ring-0 kernel translation unit with GCC's path-sensitive
analyzer (no code generation retained) and fails on any analyzer diagnostic or
compiler error. Reports are written to build/report-analyze.json via
test_report.write_reports().
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts"))
from test_report import write_reports  # noqa: E402

EXCLUDE_PREFIXES = (
    "src/arch/aarch64/",
    "src/arch/riscv64/",
    "src/os/apps/",
    "src/os/drivers/",
    "src/os/lib/",
    "src/os/ports/",
    "src/os/services/pg16d/",
    "src/os/services/mysqld/",
)

BASE_FLAGS = [
    "-std=c11", "-ffreestanding", "-fno-stack-protector", "-fno-pie", "-fno-pic",
    "-m64", "-march=x86-64", "-mno-80387", "-mno-mmx", "-mno-sse", "-mno-sse2",
    "-mno-red-zone", "-mcmodel=kernel", "-O2", "-fanalyzer",
    "-Wno-analyzer-too-complex", "-fno-diagnostics-color", "-fdiagnostics-show-option",
    "-Isrc/include", "-Isrc", "-Ithird_party/mbedtls/include",
    "-Ithird_party/fatfs/source", "-Isrc/fs/fatfs_port",
    "-DYAM_KERNEL", "-DYAM_LOCKDEP", '-DYAMOS_BUILD_STAMP="Dec 22 2026"',
]

DIAG_RE = re.compile(r"^(?P<file>[^:\n]+):(?P<line>\d+):(?:\d+:)?\s*(?P<kind>warning|error):\s*(?P<msg>.*)$")


def kernel_sources(repo: str) -> list[str]:
    files: list[str] = []
    src_root = os.path.join(repo, "src")
    for dirpath, dirnames, filenames in os.walk(src_root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for fn in sorted(filenames):
            if not fn.endswith(".c"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, repo).replace(os.sep, "/")
            if any(rel.startswith(p) for p in EXCLUDE_PREFIXES):
                continue
            files.append(rel)
    return sorted(files)


def parse_diagnostics(stderr: str) -> tuple[list[str], list[str]]:
    """Return (warnings, errors) from GCC diagnostic output."""
    warnings: list[str] = []
    errors: list[str] = []
    for line in stderr.splitlines():
        m = DIAG_RE.match(line.strip())
        if m:
            entry = f"{os.path.basename(m.group('file'))}:{m.group('line')}: {m.group('msg').strip()}"
            if m.group("kind") == "error":
                errors.append(entry)
            else:
                warnings.append(entry)
        elif "fatal error:" in line:
            errors.append(line.strip())
    return warnings, errors


def run_self_test() -> int:
    cases = [
        ("clean", "", 0, 0),
        ("null_deref",
         "src/net/dns.c:42:9: warning: dereference of NULL 'p' [-Wanalyzer-null-dereference]",
         1, 0),
        ("hard_error", "src/fs/vfs.c:10:1: error: expected ';' before '}' token", 0, 1),
        ("two_warnings",
         "src/a.c:1:1: warning: leak [-Wanalyzer-malloc-leak]\n"
         "src/a.c:9:1: warning: uninit [-Wanalyzer-use-of-uninitialized-value]",
         2, 0),
        ("ignored_note", "src/a.c:1:1: note: some context", 0, 0),
    ]
    ok_all = True
    for name, text, want_w, want_e in cases:
        w, e = parse_diagnostics(text)
        good = len(w) == want_w and len(e) == want_e
        print(f"[ANALYZE] self-test {name}: {'PASS' if good else 'FAIL'} (warnings={len(w)} errors={len(e)})")
        if not good:
            ok_all = False
    print(f"[ANALYZE] SELF-TEST {'PASS' if ok_all else 'FAIL'} ({len(cases)}/{len(cases)} cases)")
    return 0 if ok_all else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="GCC -fanalyzer static analysis gate")
    ap.add_argument("--cc", default=os.environ.get("HOST_CC", "gcc"))
    ap.add_argument("--repo", default=REPO)
    ap.add_argument("--out-dir", default=os.path.join(REPO, "build"))
    ap.add_argument("--files", default="", help="comma-separated repo-relative files (default: all kernel C sources)")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    cc = shutil.which(args.cc) or (args.cc if os.path.isfile(args.cc) else None)
    t0 = time.monotonic()
    checks: list[dict] = []

    if not cc:
        print(f"[ANALYZE] FAIL: compiler '{args.cc}' not found (install gcc >= 10 for -fanalyzer)", file=sys.stderr)
        checks.append({"name": "toolchain", "passed": False, "detail": f"compiler not found: {args.cc}"})
        write_reports("analyze", checks, time.monotonic() - t0, args.out_dir)
        return 1

    files = [f.strip() for f in args.files.split(",") if f.strip()] if args.files else kernel_sources(args.repo)
    if not files:
        print("[ANALYZE] FAIL: no kernel sources selected", file=sys.stderr)
        checks.append({"name": "sources", "passed": False, "detail": "no kernel sources selected"})
        write_reports("analyze", checks, time.monotonic() - t0, args.out_dir)
        return 1

    total_warnings = 0
    total_errors = 0
    unsupported = False
    tmpdir = tempfile.mkdtemp(prefix="yamos-analyze-")
    try:
        for rel in files:
            full = os.path.join(args.repo, rel)
            if not os.path.isfile(full):
                checks.append({"name": rel, "passed": False, "detail": "source file missing"})
                total_errors += 1
                continue
            out_obj = os.path.join(tmpdir, "out.o")
            cmd = [cc] + BASE_FLAGS + [rel, "-c", "-o", out_obj]
            try:
                proc = subprocess.run(
                    cmd, cwd=args.repo, capture_output=True, text=True, errors="replace",
                    timeout=args.timeout,
                )
            except subprocess.TimeoutExpired:
                checks.append({"name": rel, "passed": False, "detail": f"analyzer timed out after {args.timeout}s"})
                total_errors += 1
                continue
            stderr = proc.stderr
            if "unrecognized command-line option" in stderr and "fanalyzer" in stderr:
                unsupported = True
                break
            warnings, errors = parse_diagnostics(stderr)
            if proc.returncode != 0 and not errors:
                tail = stderr.strip().splitlines()[-1] if stderr.strip() else f"exit code {proc.returncode}"
                errors.append(tail)
            total_warnings += len(warnings)
            total_errors += len(errors)
            ok = not warnings and not errors
            detail = f"clean ({len(warnings)} warnings, {len(errors)} errors)"
            if not ok:
                detail = "; ".join((warnings + errors)[:3])
            checks.append({"name": rel, "passed": ok, "detail": detail})
            if not ok:
                print(f"[ANALYZE] {rel}: FAIL ({detail})", flush=True)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    if unsupported:
        print(f"[ANALYZE] FAIL: {args.cc} does not support -fanalyzer (need GCC >= 10)", file=sys.stderr)
        checks.append({"name": "toolchain", "passed": False, "detail": f"{args.cc} lacks -fanalyzer"})
        write_reports("analyze", checks, time.monotonic() - t0, args.out_dir)
        return 1

    dur = time.monotonic() - t0
    write_reports("analyze", checks, dur, args.out_dir)
    passed = sum(1 for c in checks if c["passed"])
    if total_warnings or total_errors:
        print(
            f"[ANALYZE] FAIL: {passed}/{len(checks)} files clean "
            f"({total_warnings} analyzer warnings, {total_errors} errors)",
            file=sys.stderr,
        )
        return 1
    print(f"[ANALYZE] PASS: {passed}/{len(checks)} files clean ({total_warnings} analyzer warnings, 0 errors) in {dur:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
