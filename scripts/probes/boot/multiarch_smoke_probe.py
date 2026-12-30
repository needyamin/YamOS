#!/usr/bin/env python3
"""Full multi-arch parity gate (x86_64 HAL + AArch64 + RISC-V 64).

Builds the cross-compiled Ring-3 dynamic ELF userland and freestanding
multi-core kernels for AArch64 and RISC-V 64, verifies bit-for-bit build
reproducibility, runs 2-boot QEMU virt tests (SMP 4/4 + IPI, VMM huge2m/CoW/
PAN/BTI/PAC/SUM, GICv3+ITS / PLIC, PCIe ECAM, VirtIO-blk cross-reboot
persistence, VirtIO-net DHCP lease, SHA-256 self-test, Ring-3 dynamic ELF
`/lib/ld-yamos.so` + TLS + W^X + seccomp, serial shell, clean PSCI/SBI
poweroff), emits signed multi-arch release artifacts + `ypkg3-repo-index.json`
+ SBOMs, and cryptographically verifies all Ed25519 signatures.

Writes build/report-verify-arch.json / .xml and build/arch_smoke.json and
prints a `[ARCH-GATE] RESULT:` summary line.
"""
from __future__ import annotations

import hashlib
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, REPO)
from scripts.lib.test_report import write_reports  # noqa: E402
from scripts.signing.sign_runtime_manifest import ed25519_verify  # noqa: E402

BUILD = os.path.join(REPO, "build")

AARCH64_ELF = os.path.join(BUILD, "yamarch-aarch64.elf")
AARCH64_IMG = os.path.join(BUILD, "yamarch-aarch64.img")
RISCV64_ELF = os.path.join(BUILD, "yamarch-riscv64.elf")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def verify_sig_file(path: str) -> tuple[bool, str]:
    sig_path = path + ".sig"
    if not os.path.isfile(path) or not os.path.isfile(sig_path):
        return False, f"missing {os.path.relpath(path, REPO)} or .sig"
    kv = {}
    for line in open(sig_path, encoding="utf-8"):
        if "|" in line:
            k, v = line.strip().split("|", 1)
            kv[k] = v
    if "sig" not in kv or "pub" not in kv:
        return False, f"malformed {os.path.relpath(sig_path, REPO)}"
    raw = open(path, "rb").read()
    ok = ed25519_verify(bytes.fromhex(kv["pub"]), raw, bytes.fromhex(kv["sig"]))
    return ok, f"ed25519={'valid' if ok else 'INVALID'} bytes={len(raw)}"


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


def check_hal_boundary(checks: list) -> None:
    arch_h = os.path.join(REPO, "src/arch/arch.h")
    x86_c = os.path.join(REPO, "src/arch/x86_64/arch_x86_64.c")
    main_c = os.path.join(REPO, "src/kernel/main.c")
    spin_h = os.path.join(REPO, "src/lib/spinlock.h")
    ok = False
    detail = "missing files"
    if all(os.path.isfile(p) for p in (arch_h, x86_c, main_c)):
        ah = open(arch_h, encoding="utf-8", errors="replace").read()
        xc = open(x86_c, encoding="utf-8", errors="replace").read()
        mc = open(main_c, encoding="utf-8", errors="replace").read()
        ops = [
            "early_init", "cpu_init", "smp_init", "mmu_init", "irq_init", "timer_init",
            "irq_enable", "irq_disable", "halt", "poweroff", "reboot", "serial_putc",
            "cpu_id", "cpu_count", "tlb_flush_page", "tlb_flush_asid", "tlb_flush_all",
            "tlb_shootdown", "asid_alloc", "set_tls_base", "get_tls_base",
            "icache_sync", "dcache_clean_inv", "user_access_begin", "user_access_end",
            "copy_from_user", "copy_to_user", "percpu_get", "percpu_set",
            "send_ipi", "security_features",
        ]
        missing = [o for o in ops if o not in ah]
        ok = (not missing and "arch_hal_t" in ah and "g_x86_64_hal" in xc
              and "arch_hal()" in mc and "[ARCH] HAL active:" in mc)
        detail = (f"vtable_ops={len(ops) - len(missing)}/{len(ops)} "
                  f"x86_hal={'g_x86_64_hal' in xc} main_bind={'arch_hal()' in mc}")
    checks.append({"name": "x86_64_arch_hal_boundary", "passed": ok, "detail": detail})

    # spinlock.h must be free of raw x86_64 asm instructions (delegated to arch.h)
    raw_bad = []
    if os.path.isfile(spin_h):
        sh = open(spin_h, encoding="utf-8", errors="replace").read()
        for tok in ("pushfq", "popfq", "\"cli\"", "\"sti\"", "\"pause\""):
            if tok in sh:
                raw_bad.append(tok)
        spin_ok = (not raw_bad) and ("arch_irq_save_flags" in sh or "arch_cpu_relax" in sh)
    else:
        spin_ok = False
    checks.append({"name": "spinlock_no_raw_x86_asm", "passed": spin_ok,
                   "detail": "clean portable arch.h helpers" if spin_ok else f"raw={raw_bad}"})

    fwd = all(os.path.isfile(os.path.join(REPO, "src/cpu", h)) for h in
              ("gdt.h", "idt.h", "apic.h", "tsc.h", "percpu.h", "smp.h", "power.h"))
    moved = all(os.path.isfile(os.path.join(REPO, "src/arch/x86_64", f)) for f in
                ("gdt.c", "idt.c", "apic.c", "tsc.c", "percpu.c", "smp.c",
                 "isr.asm", "syscall.asm", "arch_x86_64.c"))
    checks.append({"name": "x86_64_arch_layout", "passed": fwd and moved,
                   "detail": f"forwarding_headers={fwd} arch_x86_64_sources={moved}"})


def run_make_target(target: str) -> tuple[bool, str]:
    r = subprocess.run(["make", target], cwd=REPO, capture_output=True, text=True)
    if r.returncode != 0:
        out = (r.stderr or r.stdout).strip()
        return False, out.splitlines()[-1][:200] if out else f"make {target} failed"
    return True, f"make {target} ok"


def check_reproducible_build(checks: list, arch: str, target: str, artifact: str) -> bool:
    ok1, d1 = run_make_target(target)
    if not ok1:
        checks.append({"name": f"{arch}_build", "passed": False, "detail": d1})
        return False
    h1 = sha256_file(artifact)
    sz = os.path.getsize(artifact)
    checks.append({"name": f"{arch}_build", "passed": True,
                   "detail": f"{os.path.relpath(artifact, REPO)} ({sz} bytes)"})

    # Rebuild kernel artifact cleanly to verify deterministic bit-for-bit output
    os.remove(artifact)
    ok2, d2 = run_make_target(target)
    if not ok2:
        checks.append({"name": f"{arch}_reproducible", "passed": False, "detail": d2})
        return False
    h2 = sha256_file(artifact)
    checks.append({"name": f"{arch}_reproducible", "passed": h1 == h2,
                   "detail": f"sha256={h1[:16]}... match={h1 == h2}"})
    return h1 == h2


def smoke_aarch64(checks: list) -> None:
    prompt = b"yamos-aarch64> "
    blk_img = os.path.join(BUILD, "aarch64", "gate-blk.img")
    os.makedirs(os.path.dirname(blk_img), exist_ok=True)
    if os.path.exists(blk_img):
        os.remove(blk_img)
    with open(blk_img, "wb") as bf:
        bf.truncate(4 * 1024 * 1024)

    argv = [
        "qemu-system-aarch64", "-M", "virt,gic-version=3,highmem=off", "-cpu", "max",
        "-m", "512M", "-smp", "4", "-display", "none",
        "-serial", "stdio", "-monitor", "none",
        "-kernel", AARCH64_IMG,
        "-drive", f"if=none,id=blk0,format=raw,file={blk_img}",
        "-device", "virtio-blk-device,drive=blk0",
        "-netdev", "user,id=n0",
        "-device", "virtio-net-device,netdev=n0",
    ]

    # Boot 1: initialize VirtIO-blk persistent superblock (seq=1) & exercise shell
    g1 = SerialGuest(argv, os.path.join(BUILD, "arch_aarch64_boot1.log"))
    try:
        b1 = g1.wait_for(prompt, 25.0)
        s1 = g1.snapshot()
        checks.append({"name": "aarch64_boot_banner", "passed":
                       "[ARCH] YamOS aarch64 bootstrap (QEMU virt)" in s1,
                       "detail": "boot1 banner seen" if b1 else s1[-160:]})
        checks.append({"name": "aarch64_dtb_parsed", "passed":
                       "dtb magic=0xd00dfeed" in s1 and "mem=512MiB" in s1
                       and "cpus=4" in s1 and "stdout=/pl011@9000000" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "dtb magic" in l), "no dtb line")})
        checks.append({"name": "aarch64_mmu_4level", "passed":
                       "mmu: 4-level 4KiB tables enabled" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "mmu:" in l), "no mmu line")})
        checks.append({"name": "aarch64_gicv3_its", "passed":
                       "gicv3: gicd=0x8000000 gicr=0x80a0000" in s1 and "sre=ready" in s1 and "its=ready" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "gicv3:" in l), "no gicv3 line")})
        checks.append({"name": "aarch64_timer", "passed":
                       "timer: freq=" in s1 and "tick=100Hz ppi=30" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "timer: freq" in l), "no timer line")})
        checks.append({"name": "aarch64_vmm_huge_cow_sec", "passed":
                       "huge2m=PASS" in s1 and "cow=PASS" in s1 and "pan=1 bti=1 pac=1" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "vmm:" in l), "no vmm line")})
        checks.append({"name": "aarch64_smp_ipi", "passed":
                       "smp: online=4/4 ipi=3/3" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "smp:" in l), "no smp line")})
        checks.append({"name": "aarch64_pci_virtio_net_crypto", "passed":
                       "pci: ecam_devs=" in s1 and "net: PASS ip=10.0.2.15 crypto_sha256=PASS" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "net:" in l), "no net line")})
        checks.append({"name": "aarch64_ring3_dyn_elf", "passed":
                       "ARCH_DYN_TEST PASS arch=aarch64 pid=7 lib=42 tls=123 ltls=42 wx=blocked seccomp=ok" in s1
                       and "[ARCH] ring3: PASS seccomp_denied=1" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "ARCH_DYN_TEST" in l), "no dyn line")})
        if b1:
            out_a = g1.cmd("arch", prompt)
            checks.append({"name": "aarch64_cmd_arch", "passed":
                           "arch=aarch64 page_size=4096" in out_a and "virt_bits=48" in out_a,
                           "detail": next((l.strip() for l in out_a.splitlines() if "arch=" in l), "no arch")})
            out_m = g1.cmd("mem", prompt)
            checks.append({"name": "aarch64_cmd_mem", "passed":
                           "memory base=0x40000000 size=512 MiB dtb=parsed" in out_m,
                           "detail": next((l.strip() for l in out_m.splitlines() if "memory base" in l), "no mem")})
            out_u = g1.cmd("uname", prompt)
            checks.append({"name": "aarch64_cmd_uname", "passed":
                           "YamOS aarch64 1.1.0" in out_u,
                           "detail": next((l.strip() for l in out_u.splitlines() if "YamOS" in l), "no uname")})
            out_e = g1.cmd("echo hello-aarch64", prompt)
            checks.append({"name": "aarch64_cmd_echo", "passed": "hello-aarch64" in out_e,
                           "detail": "echo roundtrip"})
            t1_out = g1.cmd("ticks", prompt)
            time.sleep(0.8)
            t2_out = g1.cmd("ticks", prompt)
            m1 = re.search(r"ticks=(\d+)", t1_out)
            m2 = re.search(r"ticks=(\d+)", t2_out)
            t1 = int(m1.group(1)) if m1 else -1
            t2 = int(m2.group(1)) if m2 else -1
            checks.append({"name": "aarch64_timer_irq_ticks", "passed": t1 >= 0 and t2 > t1,
                           "detail": f"ticks {t1} -> {t2} (delta={t2 - t1})"})
            g1.send("halt\n")
            halted = g1.wait_for(b"[ARCH] poweroff via halt", 5.0)
            exited = False
            for _ in range(30):
                if g1.proc.poll() is not None:
                    exited = True
                    break
                time.sleep(0.1)
            checks.append({"name": "aarch64_psci_poweroff", "passed": halted and exited,
                           "detail": f"marker={halted} qemu_exit={exited}"})
    finally:
        g1.close()

    # Boot 2: verify VirtIO-blk cross-reboot persistence (seq=2, persisted=1)
    g2 = SerialGuest(argv, os.path.join(BUILD, "arch_aarch64.log"))
    try:
        b2 = g2.wait_for(prompt, 25.0)
        s2 = g2.snapshot()
        checks.append({"name": "aarch64_blk_persistence", "passed":
                       "blk: PASS seq=2 persisted=1 prev=yamos-persistent:aarch64" in s2,
                       "detail": next((l.strip() for l in s2.splitlines() if "blk:" in l), "no blk line")})
        if b2:
            g2.send("halt\n")
            g2.wait_for(b"[ARCH] poweroff via halt", 5.0)
            for _ in range(20):
                if g2.proc.poll() is not None:
                    break
                time.sleep(0.1)
    finally:
        g2.close()


def smoke_riscv64(checks: list) -> None:
    prompt = b"yamos-riscv64> "
    blk_img = os.path.join(BUILD, "riscv64", "gate-blk.img")
    os.makedirs(os.path.dirname(blk_img), exist_ok=True)
    if os.path.exists(blk_img):
        os.remove(blk_img)
    with open(blk_img, "wb") as bf:
        bf.truncate(4 * 1024 * 1024)

    argv = [
        "qemu-system-riscv64", "-M", "virt", "-m", "512M", "-smp", "4",
        "-display", "none", "-serial", "stdio", "-monitor", "none",
        "-bios", "default", "-kernel", RISCV64_ELF,
        "-drive", f"if=none,id=blk0,format=raw,file={blk_img}",
        "-device", "virtio-blk-device,drive=blk0",
        "-netdev", "user,id=n0",
        "-device", "virtio-net-device,netdev=n0",
    ]

    g1 = SerialGuest(argv, os.path.join(BUILD, "arch_riscv64_boot1.log"))
    try:
        b1 = g1.wait_for(prompt, 25.0)
        s1 = g1.snapshot()
        checks.append({"name": "riscv64_boot_banner", "passed":
                       "[ARCH] YamOS riscv64 bootstrap (QEMU virt)" in s1,
                       "detail": "boot1 banner seen" if b1 else s1[-160:]})
        checks.append({"name": "riscv64_opensbi_smode", "passed":
                       "OpenSBI" in s1 and "Domain0 Next Mode         : S-mode" in s1,
                       "detail": "OpenSBI S-mode payload" if "OpenSBI" in s1 else "no OpenSBI"})
        checks.append({"name": "riscv64_dtb_parsed", "passed":
                       "dtb magic=0xd00dfeed" in s1 and "mem=512MiB" in s1
                       and "cpus=4" in s1 and "stdout=/soc/serial@10000000" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "dtb magic" in l), "no dtb line")})
        checks.append({"name": "riscv64_mmu_sv48", "passed":
                       "mmu: Sv48 tables enabled" in s1 or "mmu: Sv39 gigapage tables enabled" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "mmu:" in l), "no mmu line")})
        checks.append({"name": "riscv64_sbi_timer", "passed":
                       "timer: freq=10000000Hz tick=100Hz sbi-time" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "timer: freq" in l), "no timer line")})
        checks.append({"name": "riscv64_vmm_huge_cow_plic", "passed":
                       "huge2m=PASS" in s1 and "cow=PASS" in s1 and "plic=1" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "vmm:" in l), "no vmm line")})
        checks.append({"name": "riscv64_smp_ipi", "passed":
                       "smp: online=4/4 ipi=3/3" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "smp:" in l), "no smp line")})
        checks.append({"name": "riscv64_pci_virtio_net_crypto", "passed":
                       "pci: ecam_devs=" in s1 and "net: PASS ip=10.0.2.15 crypto_sha256=PASS" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "net:" in l), "no net line")})
        checks.append({"name": "riscv64_ring3_dyn_elf", "passed":
                       "ARCH_DYN_TEST PASS arch=riscv64 pid=7 lib=42 tls=123 ltls=42 wx=blocked seccomp=ok" in s1
                       and "[ARCH] ring3: PASS seccomp_denied=1" in s1,
                       "detail": next((l.strip() for l in s1.splitlines() if "ARCH_DYN_TEST" in l), "no dyn line")})
        if b1:
            out_a = g1.cmd("arch", prompt)
            checks.append({"name": "riscv64_cmd_arch", "passed":
                           "arch=riscv64 page_size=4096" in out_a and ("virt_bits=48" in out_a or "virt_bits=39" in out_a),
                           "detail": next((l.strip() for l in out_a.splitlines() if "arch=" in l), "no arch")})
            out_m = g1.cmd("mem", prompt)
            checks.append({"name": "riscv64_cmd_mem", "passed":
                           "memory base=0x80000000 size=512 MiB dtb=parsed" in out_m,
                           "detail": next((l.strip() for l in out_m.splitlines() if "memory base" in l), "no mem")})
            out_u = g1.cmd("uname", prompt)
            checks.append({"name": "riscv64_cmd_uname", "passed":
                           "YamOS riscv64 1.1.0" in out_u,
                           "detail": next((l.strip() for l in out_u.splitlines() if "YamOS" in l), "no uname")})
            out_e = g1.cmd("echo hello-riscv64", prompt)
            checks.append({"name": "riscv64_cmd_echo", "passed": "hello-riscv64" in out_e,
                           "detail": "echo roundtrip"})
            t1_out = g1.cmd("ticks", prompt)
            time.sleep(0.8)
            t2_out = g1.cmd("ticks", prompt)
            m1 = re.search(r"ticks=(\d+)", t1_out)
            m2 = re.search(r"ticks=(\d+)", t2_out)
            t1 = int(m1.group(1)) if m1 else -1
            t2 = int(m2.group(1)) if m2 else -1
            checks.append({"name": "riscv64_timer_irq_ticks", "passed": t1 >= 0 and t2 > t1,
                           "detail": f"ticks {t1} -> {t2} (delta={t2 - t1})"})
            g1.send("halt\n")
            halted = g1.wait_for(b"[ARCH] poweroff via halt", 5.0)
            exited = False
            for _ in range(30):
                if g1.proc.poll() is not None:
                    exited = True
                    break
                time.sleep(0.1)
            checks.append({"name": "riscv64_sbi_poweroff", "passed": halted and exited,
                           "detail": f"marker={halted} qemu_exit={exited}"})
    finally:
        g1.close()

    g2 = SerialGuest(argv, os.path.join(BUILD, "arch_riscv64.log"))
    try:
        b2 = g2.wait_for(prompt, 25.0)
        s2 = g2.snapshot()
        checks.append({"name": "riscv64_blk_persistence", "passed":
                       "blk: PASS seq=2 persisted=1 prev=yamos-persistent:riscv64" in s2,
                       "detail": next((l.strip() for l in s2.splitlines() if "blk:" in l), "no blk line")})
        if b2:
            g2.send("halt\n")
            g2.wait_for(b"[ARCH] poweroff via halt", 5.0)
            for _ in range(20):
                if g2.proc.poll() is not None:
                    break
                time.sleep(0.1)
    finally:
        g2.close()


def check_multiarch_release_and_sbom(checks: list) -> None:
    out_dir = os.path.join(BUILD, "cloud-multiarch")
    sbom_dir = os.path.join(BUILD, "sbom")
    r_rel = subprocess.run(
        ["python3", "scripts/release/build_cloud_images.py", "--arch", "all", "--out-dir", out_dir],
        cwd=REPO, capture_output=True, text=True,
    )
    rel_out = (r_rel.stderr.strip() or r_rel.stdout.strip()) if r_rel.returncode != 0 else (r_rel.stdout.strip() or r_rel.stderr.strip())
    rel_detail = rel_out.splitlines()[-1][:180] if rel_out else f"rc={r_rel.returncode}"
    checks.append({"name": "multiarch_release_build", "passed": r_rel.returncode == 0,
                   "detail": rel_detail})

    r_sbom = subprocess.run(
        ["python3", "scripts/release/generate_sbom.py", "--out-dir", sbom_dir],
        cwd=REPO, capture_output=True, text=True,
    )
    sbom_out = (r_sbom.stderr.strip() or r_sbom.stdout.strip()) if r_sbom.returncode != 0 else (r_sbom.stdout.strip() or r_sbom.stderr.strip())
    sbom_detail = sbom_out.splitlines()[-1][:180] if sbom_out else f"rc={r_sbom.returncode}"
    checks.append({"name": "multiarch_sbom_build", "passed": r_sbom.returncode == 0,
                   "detail": sbom_detail})

    for label, path in [
        ("sig_cloud_sha256sums", os.path.join(out_dir, "SHA256SUMS")),
        ("sig_ypkg3_repo_index", os.path.join(out_dir, "ypkg3-repo-index.json")),
        ("sig_sbom_spdx", os.path.join(sbom_dir, "yamos-1.1.0.spdx.json")),
        ("sig_sbom_cdx", os.path.join(sbom_dir, "yamos-1.1.0.cdx.json")),
    ]:
        ok, det = verify_sig_file(path)
        checks.append({"name": label, "passed": ok, "detail": det})

    # Verify both multi-arch ISOs and cloud image architectures exist
    iso_a64 = os.path.join(out_dir, "yamos-1.0.0-lts-aarch64.iso")
    iso_rv = os.path.join(out_dir, "yamos-1.0.0-lts-riscv64.iso")
    checks.append({"name": "multiarch_isos_present",
                   "passed": os.path.isfile(iso_a64) and os.path.isfile(iso_rv),
                   "detail": f"aarch64_iso={os.path.exists(iso_a64)} riscv64_iso={os.path.exists(iso_rv)}"})


def main() -> int:
    os.makedirs(BUILD, exist_ok=True)
    t0 = time.monotonic()
    checks: list[dict] = []

    check_hal_boundary(checks)

    a_ok = bool(shutil.which("aarch64-linux-gnu-gcc")) and check_reproducible_build(
        checks, "aarch64", "arch-aarch64", AARCH64_IMG
    )
    if a_ok:
        smoke_aarch64(checks)

    r_ok = bool(shutil.which("riscv64-linux-gnu-gcc")) and check_reproducible_build(
        checks, "riscv64", "arch-riscv64", RISCV64_ELF
    )
    if r_ok:
        smoke_riscv64(checks)

    if a_ok and r_ok:
        check_multiarch_release_and_sbom(checks)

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
