<p align="center">
  <img src="https://img.shields.io/badge/YamOS-1.0.0--LTS-FF2D20?style=for-the-badge&amp;labelColor=1C1917" alt="YamOS Version">
</p>

<h1 align="center">YamOS</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Arch-x86__64%20SMP%20%2B%20AArch64%2FRISC--V%2064%20bootstrap-1C1917?style=flat-square" alt="Arch x86_64 + AArch64/RISC-V bootstrap">
  <img src="https://img.shields.io/badge/Language-C11%20%2B%20Spid3r-FF2D20?style=flat-square" alt="C11 and Spid3r">
  <img src="https://img.shields.io/badge/License-MIT-16A34A?style=flat-square" alt="License MIT">
</p>

## About YamOS

YamOS is an original `x86_64` cloud-server operating system written from scratch in pure-integer C11, NASM, and the Spid3r programming language. Everything between the bootloader and userland is first-party and designed for clarity, reproducibility, and cloud infrastructure:

- **Kernel & Memory:** EEVDF SMP scheduler (`NO_HZ` tickless idle, `kvm-clock`), 4-level sparse `vmemmap` PMM (`64 GiB+`), demand paging, `zram0`/disk swap + MGLRU aging, `LA57` 5-level paging and ACPI SRAT/SLIT NUMA, `cgroup v2` + PSI, and cooperative `YamGC 3.0` reclamation.
- **Storage & Hardware:** NVMe, Modern VirtIO 1.2 (`blk`/`scsi`/`net`), AHCI SATA, xHCI USB (MSC + HID hotplug), I2C/SPI/GPIO, bounded ACPI AML, crash-safe CoW `YamFS` with snapshots/rollback and mirror/RAID-Z pools, `ext4` + JBD2, FatFs R0.16 FAT32/ESP, and a disk installer TUI + unattended answer-file installer (`yaminstall`).
- **Networking:** VirtIO-net MQ, AWS ENA, GCP gVNIC, Intel `e1000` and `igb` server NIC baseline, dual-stack IPv6/ICMPv6/NDP/SLAAC/DHCPv6, 802.1Q VLAN, WireGuard `wg0`, pluggable TCP CC with BBRv2, QUIC/HTTP/3 + Wasm workers, `epoll`, `YamRing`, and `YamFilter` firewalling.
- **Zero-Trust Security & Ops:** Mandatory `YamGraph` capability monitor, `authd` (`Argon2id` + `/etc/yamos/shadow`), `YamSSH` + SFTP v3, `mtls-admin`, `yamd` DAG service supervisor, `ypkg3` with A/B rollback, `YamPods` namespaces, `cloud-init`, and ChaCha20-Poly1305 volume encryption + TPM 2.0 measured boot.
- **Web, Databases & Cloud Images:** Multi-worker `YamWeb` (`HTTP/1.1`, `h2`, TLS 1.3, `ACMEv2`), `pg16d`, `mysqld`, `SQLite 3`, `make cloud-images` (EC2 Nitro, GCE, Proxmox, KVM) with Ed25519-signed `SHA256SUMS` + dry-run/upload publication pipeline, signed SPDX/CycloneDX SBOMs, and a mixed-workload soak (`make verify-soak` / `make soak-24h`).
- **Multi-Architecture:** Architecture HAL boundary (`src/arch/arch.h`) with the x86_64 backend plus freestanding `aarch64` and `riscv64` bootstrap kernels that boot QEMU `virt` to an interactive serial shell (device-tree parsing, 4-level 4 KiB MMU / Sv39 paging, GICv3 + generic timer / SBI timer at 100 Hz, PSCI/SBI poweroff) — verified by `make verify-arch`.

## Learning YamOS

YamOS ships comprehensive documentation detailing architecture, what it supports today, and what is intentionally omitted:

- [**Developer Capabilities & Limitations Guide (`docs/doc.html`)**](docs/doc.html) — Complete breakdown of what YamOS can and cannot do, build steps, syscall map (`0–168`), and `/proc` reference.
- [**Subsystem Reference (`docs/`)**](docs/README.md) — Per-subsystem manuals maintained strictly against verified boot behavior.
- [**Known Issues & Constraints (`docs/known-issues.md`)**](docs/known-issues.md) — Open hardware/CI caveats and unimplemented features.
- [**Hardware Compatibility List (`docs/hcl.md`)**](docs/hcl.md) — Versioned NIC driver baseline and HCL probe contract.

## Quick Start

**Requirements:** Linux / WSL2 / Docker with `gcc`, `nasm`, `make`, `xorriso`, `mtools`, `dosfstools`, `qemu-system-x86_64`, `ovmf`, `swtpm`, `tpm2-tools`, `openssl`, `xxd`, `curl`, and `python3` (`cryptography`). The multi-arch gate additionally needs `gcc-aarch64-linux-gnu`, `gcc-riscv64-linux-gnu`, `qemu-system-arm`, and `qemu-system-misc` (all included in the `Dockerfile`).

```bash
# 1. Fetch Limine + pinned FatFs source
make setup

# 2. Build vendored mbed TLS 3.6.2 (required at kernel link time)
git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
    --branch v3.6.2 --depth 1 --recurse-submodules
make PYTHON=python3 \
     CFLAGS='-O2 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
     -C third_party/mbedtls/library -j4

# 3. Build ISO, launch headless QEMU, or generate cloud images
make iso
make run-serial-only
make cloud-images

# 4. Verification gates
make verify-p11                  # Cloud certification / reproducible builds / SBOMs
make verify-installer            # TUI + unattended disk installer (BIOS/UEFI boot)
make verify-cloud-publish        # Signed cloud image dry-run + tamper self-tests
make verify-soak                 # Bounded mixed-workload soak + drift report
make verify-hcl                  # NIC HCL probe (igb live bind + e1000 regression)
make verify-arch                 # AArch64 + RISC-V 64 QEMU virt smoke gates
make verify-p10-gate             # Cloud/installer/soak/HCL/multi-arch exit gate (79/79 assertions)
make soak-24h                    # Full 24-hour soak profile (86,400 s)
```

Full build targets and regression gates are documented in [`docs/build.md`](docs/build.md).

## Contributing

Ring-0 code must remain pure integer (`-mno-sse -mno-sse2 -mno-80387 -mno-mmx -mno-red-zone -mcmodel=kernel`) and warning-free under `-Wall -Wextra -Werror -DYAM_LOCKDEP`, with zero failing-test masking (`|| true`). Changes touching the sibling Spid3r toolchain must follow [`AGENTS.md`](AGENTS.md).

## Security Vulnerabilities

Please report security vulnerabilities privately rather than opening a public issue. Documented runtime boundaries live in [`docs/known-issues.md`](docs/known-issues.md).

## License

YamOS is open-source software licensed under the [MIT license](LICENSE).
