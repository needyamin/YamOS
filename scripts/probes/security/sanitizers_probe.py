#!/usr/bin/env python3
"""Phase 4 gate (`make verify-sanitizers`):
  1. Compiles UBSAN + KASAN-lite instrumented kernel objects into `build/san/`
     with `-fsanitize=undefined -fno-sanitize-recover=all -DYAM_UBSAN -DYAM_KASAN`.
  2. Links `build/san/yamkernel-san.elf` by substituting those instrumented `.o`
     files into the standard kernel link set, and packages `build/san/yamkernel-san.iso`.
  3. Boots `build/san/yamkernel-san.iso` in QEMU, runs `/bin/yam-fuzz --iters 64`,
     checks `/proc/sec_hardening` (`ubsan_hits=0 kasan_hits=0`), and asserts
     zero `[UBSAN]`, `[KASAN]`, `PANIC`, `EXCEPTION`, or `[LOCKDEP]` lines.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.probes.boot.hardware_matrix_probe import SerialVM, strip_ansi  # noqa: E402
from scripts.lib.test_report import write_reports  # noqa: E402

BAD = ("[UBSAN]", "[KASAN]", "PANIC", "Kernel EXCEPTION", "[LOCKDEP]")

SAN_SOURCES = [
    "src/lib/ubsan.c",
    "src/mem/heap.c",
    "src/crypto/pqc_fips202.c",
    "src/crypto/ml_kem768.c",
    "src/crypto/ml_dsa65.c",
    "src/crypto/aes_gcm_siv.c",
    "src/crypto/x25519.c",
    "src/crypto/ed25519.c",
    "src/nexus/mac.c",
    "src/security/audit.c",
    "src/security/keyring.c",
]


def main() -> int:
    t0 = time.monotonic()
    checks: list[dict] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "passed": bool(ok), "detail": detail[:220]})
        print(f"[SANITIZERS] {name}: {'PASS' if ok else 'FAIL'} ({detail})", flush=True)

    san_dir = os.path.join(REPO, "build/san")
    if os.path.exists(san_dir):
        shutil.rmtree(san_dir)
    os.makedirs(san_dir, exist_ok=True)

    # 1. Compile instrumented kernel translation units
    san_map: dict[str, str] = {}
    san_ok = True
    san_err = ""
    for src in SAN_SOURCES:
        rel_o = src.replace("src/", "build/", 1)[:-2] + ".o"
        out_o = os.path.join(san_dir, os.path.basename(rel_o))
        cmd = [
            "gcc", "-std=c11", "-ffreestanding", "-fno-stack-protector", "-fno-pie", "-fno-pic",
            "-m64", "-march=x86-64", "-mno-80387", "-mno-mmx", "-mno-sse", "-mno-sse2",
            "-mno-red-zone", "-mcmodel=kernel", "-O2", "-fcf-protection=branch",
            "-fsanitize=undefined", "-fno-sanitize-recover=all", "-DYAM_UBSAN", "-DYAM_KASAN",
            "-DYAM_KERNEL", "-DYAM_LOCKDEP", '-DYAMOS_BUILD_STAMP="Dec 22 2026"',
            "-Isrc/include", "-Isrc", "-Ibuild/keys", "-Ithird_party/mbedtls/include",
            "-Ithird_party/fatfs/source", "-Isrc/fs/fatfs_port",
            "-Wall", "-Wextra", "-Werror", "-c", src, "-o", out_o,
        ]
        r = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, check=False)
        if r.returncode != 0:
            san_ok = False
            san_err = f"{src}: {r.stderr.strip()[:160]}"
            break
        san_map[rel_o] = out_o
    rec("ubsan_kasan_compile", san_ok,
        f"{len(SAN_SOURCES)}/{len(SAN_SOURCES)} kernel units instrumented" if san_ok else san_err)

    # 2. Link real build/san/yamkernel-san.elf substituting instrumented .o files
    san_elf = os.path.join(san_dir, "yamkernel-san.elf")
    san_iso = os.path.join(san_dir, "yamkernel-san.iso")
    link_ok = False
    iso_ok = False
    if san_ok:
        mk = subprocess.check_output(
            ["make", "-n", "build/yamkernel.elf", "-B", "-o", "build/net/yamos-server.crt"],
            cwd=REPO, text=True, stderr=subprocess.DEVNULL,
        )
        link_line = ""
        for ln in mk.splitlines():
            if "-T linker.ld" in ln and "-o build/yamkernel.elf" in ln:
                link_line = ln.strip()
                break
        if link_line:
            parts = link_line.split()
            out_parts = []
            i = 0
            while i < len(parts):
                tok = parts[i]
                if tok == "-o" and i + 1 < len(parts):
                    out_parts.extend(["-o", san_elf])
                    i += 2
                    continue
                out_parts.append(san_map.get(tok, tok))
                i += 1
            lr = subprocess.run(out_parts, cwd=REPO, capture_output=True, text=True, check=False)
            link_ok = lr.returncode == 0 and os.path.isfile(san_elf)
            if not link_ok:
                rec("ubsan_kasan_link", False, lr.stderr.strip()[:200])
            else:
                rec("ubsan_kasan_link", True, f"linked {len(san_map)} instrumented objects into {san_elf}")
        else:
            rec("ubsan_kasan_link", False, "could not extract kernel link command from Makefile")

    # 3. Package build/san/yamkernel-san.iso
    if link_ok:
        san_root = os.path.join(san_dir, "iso_root")
        shutil.copytree(os.path.join(REPO, "build/iso_root"), san_root)
        shutil.copy2(san_elf, os.path.join(san_root, "boot/yamkernel.elf"))
        xr = subprocess.run([
            "xorriso", "-as", "mkisofs",
            "-b", "boot/limine/limine-bios-cd.bin",
            "-no-emul-boot", "-boot-load-size", "4", "-boot-info-table",
            "--efi-boot", "boot/limine/limine-uefi-cd.bin",
            "-efi-boot-part", "--efi-boot-image", "--protective-msdos-label",
            san_root, "-o", san_iso,
        ], cwd=REPO, capture_output=True, text=True, check=False)
        br = subprocess.run(["./limine-git/limine", "bios-install", san_iso],
                            cwd=REPO, capture_output=True, text=True, check=False) if xr.returncode == 0 else None
        iso_ok = (xr.returncode == 0 and br is not None and br.returncode == 0 and os.path.isfile(san_iso))
        rec("ubsan_kasan_iso", iso_ok, "packaged build/san/yamkernel-san.iso" if iso_ok else (xr.stderr[-160:]))

    # 4. Boot the REAL instrumented sanitizer ISO in QEMU & run /bin/yam-fuzz
    disk = os.path.join(REPO, "build/yamos-fat32.disk")
    sock = os.path.join(tempfile.gettempdir(), f"yamos_san_{os.getpid()}.sock")
    log_path = os.path.join(REPO, "build/sanitizers_probe.log")
    out_fuzz = out_sec = full_log = ""
    boot_ok = False
    if iso_ok:
        qargs = [
            "qemu-system-x86_64", "-machine", "q35", "-cdrom", san_iso,
            "-drive", f"file={disk},format=raw,if=none,id=vd0",
            "-device", "virtio-blk-pci,drive=vd0",
            "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
            "-m", "512M", "-smp", "2", "-display", "none",
            "-serial", f"unix:{sock},server,nowait",
            "-boot", "d", "-no-reboot", "-no-shutdown",
        ]
        with SerialVM(qargs, sock, log_path) as vm:
            boot_ok = vm.wait_boot(150.0)
            if boot_ok:
                out_fuzz = vm.run_cmd("/bin/yam-fuzz --iters 64", wait_marker="YAM_FUZZ PASS", timeout_s=90.0)
                out_sec = vm.run_cmd("cat /proc/sec_hardening", wait_marker="kasan_hits=", timeout_s=20.0)
            full_log = strip_ansi(vm.snapshot())

    rec("san_iso_boot_and_fuzz", boot_ok and "YAM_FUZZ PASS" in out_fuzz,
        "YAM_FUZZ PASS on instrumented ISO" if ("YAM_FUZZ PASS" in out_fuzz) else "failed/skipped")
    bad = [m for m in BAD if m in full_log]
    hits_ok = bool(re.search(r"ubsan_hits=0\s+kasan_hits=0", out_sec))
    rec("zero_sanitizer_hits", boot_ok and hits_ok and not bad,
        next((l.strip() for l in out_sec.splitlines() if "kasan_hits=" in l), "missing") if not bad else "found: " + ",".join(bad))

    dt = time.monotonic() - t0
    write_reports("verify-sanitizers", checks, dt, os.path.join(REPO, "build"))
    passed = sum(1 for c in checks if c["passed"])
    print(f"[SANITIZERS] RESULT: {passed}/{len(checks)} passed in {dt:.1f}s")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
