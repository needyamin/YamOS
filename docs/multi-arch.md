# Multi-Architecture Support (`x86_64` + `aarch64` + `riscv64`)

This document describes YamOS's three-architecture HAL contract, the QEMU-verified AArch64 and RISC-V 64 kernels, multi-arch Ring-3 dynamic ELF execution, reproducible signed release artifacts, and the remaining external items (Spid3r cross-targets and physical ARM64/RISC-V hardware).

## Architecture Overview

| Subsystem | `x86_64` | `aarch64` (`src/arch/aarch64/`) | `riscv64` (`src/arch/riscv64/`) |
| --- | --- | --- | --- |
| Boot | Limine BIOS/UEFI + ACPI/MADT | arm64 Image header + FDT (`-M virt,gic-version=3,highmem=off`) | OpenSBI v1.3 S-mode + FDT (`-M virt`) |
| MMU / VMM | 4-level/LA57, PCID, huge pages, CoW, W^X | 4-level 4 KiB tables, ASID, 2 MiB huge pages, live CoW, W^X | Sv48 (Sv39 fallback), ASID, 2 MiB huge pages, live CoW, W^X |
| Hardening | NX, SMEP, SMAP, PCID | PXN, PAN (`PSTATE.PAN`), BTI, PAC | PMP, S/U separation (`sstatus.SUM=0`), NX |
| IRQ / Timer | LAPIC + IO-APIC / x2APIC, TSC/HPET 100 Hz | GICv3 + ITS probe, ARM generic timer PPI 30 (100 Hz) | PLIC + AIA/IMSIC probe, SBI `TIME` (100 Hz) |
| SMP & IPI | AP startup + `APIC_VEC_TLB` shootdown (up to 256) | PSCI `CPU_ON` 4/4 + GIC SGI (`ipi=3/3`) | SBI `HSM` 4/4 + SBI `sPI`/`RFENCE` (`ipi=3/3`) |
| I/O & Crypto | Full PCIe, VirtIO, NVMe, AHCI, xHCI, mbedTLS | PCIe ECAM scan, VirtIO-blk (CRC32C persistent superblock), VirtIO-net DHCP (`10.0.2.15`), SHA-256 self-test | PCIe ECAM scan, VirtIO-blk (CRC32C persistent superblock), VirtIO-net DHCP (`10.0.2.15`), SHA-256 self-test |
| Ring-3 ABI | `/lib/ld-yamos.so`, Variant II TLS (`%fs:0`), `syscall` | `/lib/ld-yamos.so`, Variant I TLS (`TPIDR_EL0`, 16 B TCB), `svc #0` | `/lib/ld-yamos.so`, Variant I TLS (`tp`, 16 B TCB), `ecall` |
| Poweroff | ACPI FADT `PM1a_CNT_BLK` | PSCI `SYSTEM_OFF` / `SYSTEM_RESET` | SBI `SRST` |

## Shared HAL Contract (`src/arch/arch.h` & `src/arch/common/`)

- `src/arch/arch.h` defines the portable `arch_hal_t` vtable (31 core callbacks covering early init, SMP, TLB/ASID/shootdown, TLS base, cache maintenance, PAN/SMAP/SUM-guarded usercopy, per-CPU state, IPIs, and security feature flags), `arch_trap_frame_t`, per-ISA `arch_context_t`, and portable inline helpers (`arch_cpu_relax()`, `arch_mb()`, `arch_rmb()`, `arch_wmb()`, `arch_irq_save_flags()`, `arch_irq_restore_flags()`).
- `src/arch/x86_64/arch_x86_64.c` implements the full vtable with `stac`/`clac` guarded on SMAP and `invpcid` guarded on hardware support; `src/kernel/main.c` binds and logs `[ARCH] HAL active: ... sec=0x%x`.
- `src/lib/spinlock.h` delegates all barriers, pause/yield, and IRQ save/restore operations to `src/arch/arch.h` with zero raw `x86_64` inline assembly.
- `src/arch/common/` holds shared freestanding multi-arch components excluded from the `x86_64` kernel build (`arch_fdt.h`, `arch_pmm.h`, `arch_virtio.h`, `arch_user.h`, plus Ring-3 fixtures `arch_libc.c`, `arch_user_lib.c`, `arch_dyn_test.c`).

## Multi-Arch Ring-3 Dynamic ELF & TLS

`src/os/lib/ldso/ldso.c` and `src/os/lib/libyam/syscall.h` compile cleanly for `x86_64`, `aarch64`, and `riscv64`:
- Strict `W^X` segment validation and `mprotect` enforcement.
- Variant II TLS (`LDSO_TCB_RESERVE = 2048`) on `x86_64`.
- Variant I TLS (`LDSO_TCB_RESERVE = 16`, matching the 16-byte ABI TCB header) on `aarch64` (`TPIDR_EL0 = tcb`) and `riscv64` (`tp = tcb + 16`, `dtv = *(tp - 16)`).
- Verified live inside EL0 (`aarch64`) and U-mode (`riscv64`) via `/bin/dyn-test`:
  - `ARCH_DYN_TEST PASS arch=aarch64 pid=7 lib=42 tls=123 ltls=42 wx=blocked seccomp=ok`
  - `ARCH_DYN_TEST PASS arch=riscv64 pid=7 lib=42 tls=123 ltls=42 wx=blocked seccomp=ok`

## Build & Verification Targets

```sh
make arch-userland-aarch64 arch-userland-riscv64   # Cross-compile Ring-3 ELF/SO + initrd_gen.h
make arch-aarch64 arch-riscv64                     # Build freestanding AArch64 / RISC-V 64 kernels
make multiarch-release                             # Build signed multi-arch images, ISOs, ypkg3 index & SBOMs
make verify-arch                                   # Full 3-ISA parity gate (reproducibility, 2-boot QEMU, signatures)
```

## Multi-Arch Release Artifacts & SBOMs

- `scripts/release/build_cloud_images.py --arch all --out-dir build/cloud-multiarch` preserves default `x86_64` behavior and adds:
  - `aws-graviton-aarch64` (`raw`, `qcow2`, deterministic `yamos-1.0.0-lts-aarch64.iso`)
  - `ampere-altra-aarch64` (`qcow2`)
  - `sifive-riscv64` (`qcow2`, deterministic `yamos-1.0.0-lts-riscv64.iso`)
  - Ed25519-signed `ypkg3-repo-index.json` + `.sig` and `SHA256SUMS` + `.sig`
- `scripts/release/generate_sbom.py --out-dir build/sbom` includes `YamKernel-AArch64`, `YamKernel-RISCV64`, `ld-yamos-aarch64`, `ld-yamos-riscv64`, and hashes all present multi-arch binaries and cloud images with Ed25519-signed SPDX 2.3 and CycloneDX 1.5 JSON.

## Honest Boundary (Pending External Work)

The following items are **not** claimed complete and remain unchecked in `plan.html`:
- **`p2-t4` (Spid3r cross-targets & full daemon port):** `C:\Users\needyamin\OneDrive\Desktop\spid3r` currently supports `x86_64-unknown-yamos` only; `aarch64-unknown-yamos` and `riscv64-unknown-yamos` compiler targets and porting all core daemons (`authd`, `yamssh`, `httpd`, `YSBASE`) to ARM64/RISC-V remain future work.
- **`p2-g1` (Full daemon parity across all 3 ISAs):** QEMU verifies Ring-3 dynamic ELF execution (`/bin/dyn-test`), SMP 4/4, VirtIO-blk persistence, VirtIO-net DHCP, SHA-256 self-test, and serial shell on AArch64 and RISC-V 64; full `YamFS`, TLS, `authd`, `yamssh`, and `httpd` parity on ARM64/RISC-V depends on `p2-t4`.
- **`p2-g2` (Physical ARM64 / RISC-V 64 silicon):** Bare-metal validation on physical Ampere Altra / Graviton and SiFive/RISC-V 64 servers (including 24-hour soak and storage crash testing) has not been executed.
