#!/usr/bin/env python3
"""Phase 10 t5: multi-arch HAL + AArch64 / RISC-V 64 QEMU virt smoke gate.

Builds the freestanding bootstrap kernels in src/arch/aarch64 and
src/arch/riscv64 with the cross toolchains, boots each one on its QEMU virt
machine, drives the serial shell (`arch`, `mem`, `uname`, `ticks`, `echo`,
`uptime`, `halt`) and verifies the architecture bring-up markers:

  AArch64 : arm64 Image header boot, DTB parse, 4-level 4 KiB MMU, GICv3
            (system register interface), ARM generic timer at 100 Hz,
            PSCI SYSTEM_OFF.
  RISC-V  : OpenSBI S-mode payload, DTB parse, Sv39 paging, SBI TIME timer
            at 100 Hz with S-mode timer interrupt dispatch, SBI SRST.

Also checks that the arch HAL boundary (src/arch/arch.h + arch_x86_64.c +
main.c HAL binding) is present in the x86_64 kernel.

Writes build/report-verify-arch.json / .xml and build/arch_smoke.json and
prints a `[ARCH-GATE] RESULT:` summary line.
"""
from __future__ import annotations

import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts"))
from test_report import write_reports  # noqa: E402

BUILD = os.path.join(REPO, "build")

AARCH64_SRCS = ["src/arch/aarch64/start.S", "src/arch/aarch64/vectors.S",
                "src/arch/aarch64/arch_aarch64.c"]
RISCV64_SRCS = ["src/arch/riscv64/start.S", "src/arch/riscv64/trap.S",
                "src/arch/riscv64/arch_riscv64.c"]

AARCH64_ELF = os.path.join(BUILD, "yamarch-aarch64.elf")
AARCH64_IMG = os.path.join(BUILD, "yamarch-aarch64.img")
RISCV64_ELF = os.path.join(BUILD, "yamarch-riscv64.elf")


class SerialGuest:
    """QEMU guest driven through a pty-backed serial console."""

    def __init__(self, argv: list[str], log_path: str):
        self.log_path = log_path
        self.master, slave = pty.openpty()
        self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave)
        os.close(slave)
        self.buf = b""

    def _pump(self, timeout: float) -> None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            r, _, _ = select.select([self.master], [], [], 0.05)
            if not r:
                continue
            try:
                data = os.read(self.master, 4096)
            except OSError:
                break
            if not data:
                break
            self.buf += data

    def wait_for(self, needle: bytes, timeout: float, start: int = 0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if needle in self.buf[start:]:
                return True
            self._pump(0.1)
        return needle in self.buf[start:]

    def send(self, text: str) -> None:
        os.write(self.master, text.encode())

    def cmd(self, line: str, prompt: bytes, timeout: float = 5.0) -> str:
        start = len(self.buf)
        self.send(line + "\n")
        self.wait_for(prompt, timeout, start)
        self._pump(0.15)
        return self.buf[start:].decode("utf-8", "replace")

    def snapshot(self) -> str:
        return self.buf.decode("utf-8", "replace")

    def close(self) -> None:
        try:
            self.proc.kill()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            pass
        try:
            os.close(self.master)
        except OSError:
            pass
        with open(self.log_path, "wb") as f:
            f.write(self.buf)


def compile_arch(checks: list, arch: str, cc: str, args: list[str], elf: str) -> bool:
    ok = shutil.which(cc) is not None
    detail = f"cc={cc}"
    if not ok:
        detail = f"missing cross compiler: {cc}"
    else:
        r = subprocess.run([cc] + args, cwd=REPO, capture_output=True, text=True)
        if r.returncode != 0:
            ok = False
            out = (r.stderr or r.stdout).strip()
            detail = out.splitlines()[-1][:200] if out else "compile failed"
        else:
            detail = f"{os.path.relpath(elf, REPO)} ({os.path.getsize(elf)} bytes)"
    checks.append({"name": f"{arch}_build", "passed": ok, "detail": detail})
    return ok


def smoke_aarch64(checks: list) -> None:
    arch = "aarch64"
    prompt = b"yamos-aarch64> "
    log = os.path.join(BUILD, "arch_aarch64.log")
    g = SerialGuest([
        "qemu-system-aarch64", "-M", "virt,gic-version=3", "-cpu", "cortex-a72",
        "-m", "256M", "-smp", "1", "-display", "none",
        "-serial", "stdio", "-monitor", "none",
        "-kernel", AARCH64_IMG,
    ], log)
    try:
        booted = g.wait_for(prompt, 15.0)
        snap = g.snapshot()
        checks.append({"name": "aarch64_boot_banner", "passed":
                       "[ARCH] YamOS aarch64 bootstrap (QEMU virt)" in snap,
                       "detail": "banner seen" if booted else snap[-160:]})
        checks.append({"name": "aarch64_dtb_parsed", "passed":
                       "dtb magic=0xd00dfeed" in snap and "mem=256MiB" in snap
                       and "cpus=1" in snap and "stdout=/pl011@9000000" in snap,
                       "detail": next((l.strip() for l in snap.splitlines() if "dtb magic" in l), "no dtb line")})
        checks.append({"name": "aarch64_mmu_4level", "passed":
                       "mmu: 4-level 4KiB tables enabled" in snap
                       and "1GiB blocks device@0x0 normal@0x40000000" in snap,
                       "detail": next((l.strip() for l in snap.splitlines() if "mmu:" in l), "no mmu line")})
        checks.append({"name": "aarch64_gicv3", "passed":
                       "gicv3: gicd=0x8000000 gicr=0x80a0000" in snap and "sre=ready" in snap,
                       "detail": next((l.strip() for l in snap.splitlines() if "gicv3:" in l), "no gicv3 line")})
        checks.append({"name": "aarch64_timer", "passed":
                       "timer: freq=" in snap and "tick=100Hz ppi=30" in snap,
                       "detail": next((l.strip() for l in snap.splitlines() if "timer: freq" in l), "no timer line")})
        if not booted:
            return
        out = g.cmd("arch", prompt)
        checks.append({"name": "aarch64_cmd_arch", "passed":
                       "arch=aarch64 page_size=4096" in out and "virt_bits=48" in out,
                       "detail": next((l.strip() for l in out.splitlines() if "arch=" in l), "no arch output")})
        out = g.cmd("mem", prompt)
        checks.append({"name": "aarch64_cmd_mem", "passed":
                       "memory base=0x40000000 size=256 MiB dtb=parsed" in out,
                       "detail": next((l.strip() for l in out.splitlines() if "memory base" in l), "no mem output")})
        out = g.cmd("uname", prompt)
        checks.append({"name": "aarch64_cmd_uname", "passed":
                       "YamOS aarch64 1.0.0-LTS bootstrap (multi-arch HAL)" in out,
                       "detail": next((l.strip() for l in out.splitlines() if "YamOS" in l), "no uname output")})
        out = g.cmd("echo hello-aarch64", prompt)
        checks.append({"name": "aarch64_cmd_echo", "passed": "hello-aarch64" in out,
                       "detail": "echo roundtrip" if "hello-aarch64" in out else out[-120:]})
        t1_out = g.cmd("ticks", prompt)
        time.sleep(0.8)
        t2_out = g.cmd("ticks", prompt)
        m1 = re.search(r"ticks=(\d+)", t1_out)
        m2 = re.search(r"ticks=(\d+)", t2_out)
        t1 = int(m1.group(1)) if m1 else -1
        t2 = int(m2.group(1)) if m2 else -1
        checks.append({"name": "aarch64_timer_irq_ticks", "passed": t1 >= 0 and t2 > t1,
                       "detail": f"ticks {t1} -> {t2} (delta={t2 - t1} in 0.8s)"})
        g.send("halt\n")
        halted = g.wait_for(b"[ARCH] poweroff via halt", 5.0)
        exited = False
        for _ in range(30):
            if g.proc.poll() is not None:
                exited = True
                break
            time.sleep(0.1)
        checks.append({"name": "aarch64_psci_poweroff", "passed": halted and exited,
                       "detail": f"marker={halted} qemu_exit={exited}"})
    finally:
        g.close()


def smoke_riscv64(checks: list) -> None:
    arch = "riscv64"
    prompt = b"yamos-riscv64> "
    log = os.path.join(BUILD, "arch_riscv64.log")
    g = SerialGuest([
        "qemu-system-riscv64", "-M", "virt", "-m", "256M", "-smp", "1",
        "-display", "none", "-serial", "stdio", "-monitor", "none",
        "-bios", "default", "-kernel", RISCV64_ELF,
    ], log)
    try:
        booted = g.wait_for(prompt, 20.0)
        snap = g.snapshot()
        checks.append({"name": "riscv64_boot_banner", "passed":
                       "[ARCH] YamOS riscv64 bootstrap (QEMU virt)" in snap,
                       "detail": "banner seen" if booted else snap[-160:]})
        checks.append({"name": "riscv64_opensbi_smode", "passed":
                       "OpenSBI" in snap and "Domain0 Next Mode         : S-mode" in snap,
                       "detail": "OpenSBI S-mode payload" if "OpenSBI" in snap else "no OpenSBI banner"})
        checks.append({"name": "riscv64_dtb_parsed", "passed":
                       "dtb magic=0xd00dfeed" in snap and "mem=256MiB" in snap
                       and "cpus=1" in snap and "stdout=/soc/serial@10000000" in snap,
                       "detail": next((l.strip() for l in snap.splitlines() if "dtb magic" in l), "no dtb line")})
        checks.append({"name": "riscv64_mmu_sv39", "passed":
                       "mmu: Sv39 gigapage tables enabled" in snap
                       and "device@0x0 normal@0x80000000" in snap,
                       "detail": next((l.strip() for l in snap.splitlines() if "mmu:" in l), "no mmu line")})
        checks.append({"name": "riscv64_sbi_timer", "passed":
                       "timer: freq=10000000Hz tick=100Hz sbi-time" in snap,
                       "detail": next((l.strip() for l in snap.splitlines() if "timer: freq" in l), "no timer line")})
        if not booted:
            return
        out = g.cmd("arch", prompt)
        checks.append({"name": "riscv64_cmd_arch", "passed":
                       "arch=riscv64 page_size=4096" in out and "virt_bits=39" in out,
                       "detail": next((l.strip() for l in out.splitlines() if "arch=" in l), "no arch output")})
        out = g.cmd("mem", prompt)
        checks.append({"name": "riscv64_cmd_mem", "passed":
                       "memory base=0x80000000 size=256 MiB dtb=parsed" in out,
                       "detail": next((l.strip() for l in out.splitlines() if "memory base" in l), "no mem output")})
        out = g.cmd("uname", prompt)
        checks.append({"name": "riscv64_cmd_uname", "passed":
                       "YamOS riscv64 1.0.0-LTS bootstrap (multi-arch HAL)" in out,
                       "detail": next((l.strip() for l in out.splitlines() if "YamOS" in l), "no uname output")})
        out = g.cmd("echo hello-riscv64", prompt)
        checks.append({"name": "riscv64_cmd_echo", "passed": "hello-riscv64" in out,
                       "detail": "echo roundtrip" if "hello-riscv64" in out else out[-120:]})
        t1_out = g.cmd("ticks", prompt)
        time.sleep(0.8)
        t2_out = g.cmd("ticks", prompt)
        m1 = re.search(r"ticks=(\d+)", t1_out)
        m2 = re.search(r"ticks=(\d+)", t2_out)
        t1 = int(m1.group(1)) if m1 else -1
        t2 = int(m2.group(1)) if m2 else -1
        checks.append({"name": "riscv64_timer_irq_ticks", "passed": t1 >= 0 and t2 > t1,
                       "detail": f"ticks {t1} -> {t2} (delta={t2 - t1} in 0.8s)"})
        g.send("halt\n")
        halted = g.wait_for(b"[ARCH] poweroff via halt", 5.0)
        exited = False
        for _ in range(30):
            if g.proc.poll() is not None:
                exited = True
                break
            time.sleep(0.1)
        checks.append({"name": "riscv64_sbi_poweroff", "passed": halted and exited,
                       "detail": f"marker={halted} qemu_exit={exited}"})
    finally:
        g.close()


def check_hal_boundary(checks: list) -> None:
    arch_h = os.path.join(REPO, "src/arch/arch.h")
    x86_c = os.path.join(REPO, "src/arch/x86_64/arch_x86_64.c")
    main_c = os.path.join(REPO, "src/kernel/main.c")
    ok = False
    detail = "missing files"
    if all(os.path.isfile(p) for p in (arch_h, x86_c, main_c)):
        ah = open(arch_h, encoding="utf-8", errors="replace").read()
        xc = open(x86_c, encoding="utf-8", errors="replace").read()
        mc = open(main_c, encoding="utf-8", errors="replace").read()
        ops = ["early_init", "cpu_init", "mmu_init", "irq_init", "timer_init",
               "irq_enable", "irq_disable", "halt", "poweroff", "reboot",
               "serial_putc", "cpu_id", "cpu_count"]
        missing = [o for o in ops if o not in ah]
        ok = (not missing and "arch_hal_t" in ah and "g_x86_64_hal" in xc
              and "arch_hal()" in mc and "[ARCH] HAL active:" in mc)
        detail = (f"vtable_ops={len(ops) - len(missing)}/{len(ops)} "
                  f"x86_hal={'g_x86_64_hal' in xc} main_bind={'arch_hal()' in mc}")
    checks.append({"name": "x86_64_arch_hal_boundary", "passed": ok, "detail": detail})

    # The x86_64 CPU/arch sources must live under src/arch/x86_64 with the
    # legacy src/cpu/*.h forwarding headers still resolving.
    fwd = all(os.path.isfile(os.path.join(REPO, "src/cpu", h)) for h in
              ("gdt.h", "idt.h", "apic.h", "tsc.h", "percpu.h", "smp.h", "power.h"))
    moved = all(os.path.isfile(os.path.join(REPO, "src/arch/x86_64", f)) for f in
                ("gdt.c", "idt.c", "apic.c", "tsc.c", "percpu.c", "smp.c",
                 "isr.asm", "syscall.asm", "arch_x86_64.c"))
    checks.append({"name": "x86_64_arch_layout", "passed": fwd and moved,
                   "detail": f"forwarding_headers={fwd} arch_x86_64_sources={moved}"})


def main() -> int:
    os.makedirs(BUILD, exist_ok=True)
    t0 = time.monotonic()
    checks: list[dict] = []

    check_hal_boundary(checks)

    a_ok = compile_arch(
        checks, "aarch64", "aarch64-linux-gnu-gcc",
        ["-ffreestanding", "-nostdlib", "-static", "-mgeneral-regs-only",
         "-mno-outline-atomics", "-O2", "-Wall", "-Wextra", "-Werror",
         "-Isrc/arch", "-Wl,--build-id=none",
         "-Wl,-T,src/arch/aarch64/linker.ld", "-o", AARCH64_ELF] + AARCH64_SRCS,
        AARCH64_ELF,
    )
    if a_ok:
        # objcopy needs the output path as the last argument
        oc = "aarch64-linux-gnu-objcopy"
        r = subprocess.run([oc, "-O", "binary", AARCH64_ELF, AARCH64_IMG],
                           cwd=REPO, capture_output=True, text=True)
        if r.returncode != 0:
            checks.append({"name": "aarch64_image", "passed": False,
                           "detail": (r.stderr or r.stdout).strip()[:160]})
            a_ok = False
        else:
            checks.append({"name": "aarch64_image", "passed": True,
                           "detail": f"{os.path.relpath(AARCH64_IMG, REPO)} ({os.path.getsize(AARCH64_IMG)} bytes, arm64 Image header)"})
    if a_ok:
        smoke_aarch64(checks)
    else:
        checks.append({"name": "aarch64_boot_banner", "passed": False,
                       "detail": "skipped due to build failure"})

    r_ok = compile_arch(
        checks, "riscv64", "riscv64-linux-gnu-gcc",
        ["-march=rv64imac_zicsr", "-mabi=lp64", "-mcmodel=medany", "-mno-relax",
         "-ffreestanding", "-nostdlib", "-static", "-O2", "-Wall", "-Wextra",
         "-Werror", "-Isrc/arch", "-Wl,--build-id=none",
         "-Wl,-T,src/arch/riscv64/linker.ld", "-o", RISCV64_ELF] + RISCV64_SRCS,
        RISCV64_ELF,
    )
    if r_ok:
        smoke_riscv64(checks)
    else:
        checks.append({"name": "riscv64_boot_banner", "passed": False,
                       "detail": "skipped due to build failure"})

    dt = time.monotonic() - t0
    fails = sum(1 for c in checks if not c["passed"])
    write_reports("verify-arch", checks, dt, BUILD)
    summary = {
        "suite": "verify-arch",
        "passed": fails == 0,
        "duration_s": round(dt, 1),
        "checks": checks,
    }
    with open(os.path.join(BUILD, "arch_smoke.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    for c in checks:
        print(f"[ARCH-GATE] {'PASS' if c['passed'] else 'FAIL'} {c['name']}: {c['detail']}",
              flush=True)
    total = len(checks)
    if fails == 0:
        print(f"[ARCH-GATE] RESULT: PASS {total}/{total} checks in {dt:.1f}s", flush=True)
        return 0
    print(f"[ARCH-GATE] RESULT: FAIL {total - fails}/{total} checks in {dt:.1f}s", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
