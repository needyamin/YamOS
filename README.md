<p align="center">
  <a href="docs/assets/YamOS.png">
    <img src="docs/assets/yamos-logo-256.png" alt="YamOS Logo" width="128">
  </a>
</p>

<h1 align="center">YamOS</h1>

<p align="center">
  <img src="https://img.shields.io/badge/YamOS-1.1.0-D92D20?style=for-the-badge&amp;labelColor=18181B" alt="YamOS 1.1.0">
</p>

<p align="center">
  <strong>A clean-slate <code>x86_64</code> cloud-server operating system written in pure-integer C11, Assembly, and Spid3r.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Arch-x86__64%20SMP%20%2B%20AArch64%2FRISC--V%2064%20HAL-18181B?style=flat-square" alt="Arch x86_64 + AArch64/RISC-V 64 HAL">
  <img src="https://img.shields.io/badge/Kernel-C11%20%2B%20ASM%20%2B%20Zero--GC%20Spid3r-D92D20?style=flat-square" alt="Kernel Languages">
  <img src="https://img.shields.io/badge/ABI-170%20Syscalls%20%2B%20ld--yamos.so-0F766E?style=flat-square" alt="Syscall ABI">
  <img src="https://img.shields.io/badge/License-MIT-16A34A?style=flat-square" alt="License MIT">
</p>

<p align="center">
  <a href="docs/html/doc.html">Developer Guide (<code>doc.html</code>)</a> &middot;
  <a href="docs/architecture.md">Architecture</a> &middot;
  <a href="docs/build.md">Build &amp; Gates</a> &middot;
  <a href="docs/hcl.md">Hardware Compatibility</a> &middot;
  <a href="docs/known-issues.md">Known Issues</a>
</p>

<p align="center">
  <img src="docs/assets/svg/arch.svg" alt="YamOS Architecture Overview" width="100%">
</p>

## Overview

YamOS is an original, headless server operating system built from scratch around the **YamGraph** capability/resource graph and tightly integrated with the **Spid3r** compiler toolchain. Everything between the Limine bootloader handoff and the userland prompt is first-party and designed for determinism, hardware isolation, and cloud infrastructure.

| Layer | Implementation | Scope |
| --- | --- | --- |
| **Core Kernel Core** | Pure-integer C11 (`-mno-sse -mno-red-zone -mcmodel=kernel -DYAM_LOCKDEP`) &amp; Assembly | Scheduler, sparse `vmemmap` PMM, VMM/CoW, VFS, dual-stack TCP/IPv6, drivers, YamGraph, syscall ABI (`SYS_MAX=170`) |
| **Ring-0 Zero-GC Spid3r** | Freestanding AOT Spid3r (`--profile=kernel`) | `YamFS` B+tree engine (`yamfs_engine.o`), `YamFilter` firewall engine (`yamfilter.o`), kernel helpers (`spid3r_khelper.o`) |
| **Userland &amp; Daemons** | Spid3r AOT/JIT + C11 + `/lib/ld-yamos.so` | `yamd` DAG supervisor, `authd`, `YamSSH`, `YamWeb`, `ypkg3`, `yamctl` (`YamPods`), `cloud-init`, `ysbased`, `yamdbctl`, CLI suite |
| **Multi-Arch HAL** | `src/arch/arch.h` vtable (`x86_64`, `aarch64`, `riscv64`) | Full `x86_64` OS + bootable `aarch64` and `riscv64` QEMU `virt` bootstrap kernels with interactive serial shells |

## Core Capabilities

- **SMP Scheduling &amp; Virtual Memory:** RB-tree EEVDF scheduler (tested to 16 CPUs / 2,048 threads, 256-CPU ceiling), tickless `NO_HZ` idle (`IA32_TSC_DEADLINE` / `lapic-oneshot`), `kvm-clock` + invariant TSC/HPET, sparse `vmemmap` (`64 GiB+` guests / `4 TiB` sparse ceiling), Buddy + per-CPU PCP, `LA57` 5-level paging, ACPI `SRAT`/`SLIT` NUMA, `zram0`/disk swap + MGLRU, `cgroup v2` + PSI, and cooperative `YamGC 3.0` pressure reclamation.
- **Storage, Crash Safety &amp; Bare-Metal I/O:** PCIe ECAM + MSI-X, NVMe (per-CPU queues), Modern VirtIO 1.2 (`blk`/`scsi`/`rng`), AHCI SATA, xHCI USB (Mass Storage + HID hotplug), I2C/SPI/GPIO frameworks, bounded ACPI AML, `ext4` + JBD2 journaling, FatFs R0.16 (`/boot/efi` ESP), and crash-safe Copy-on-Write **YamFS** with LZ4 compression, CRC32C scrubbing, point-in-time snapshots/rollback, and mirror/RAID-Z pools.
- **Cloud Networking &amp; Transport:** Multi-queue `virtio-net`, AWS ENA, GCP gVNIC, Intel `e1000` and `igb` server NIC baseline, dual-stack IPv6/ICMPv6/NDP/SLAAC/DHCPv6, 802.1Q VLAN, WireGuard (`wg0`), pluggable TCP CC (CUBIC + BBRv2), QUIC/HTTP/3 + Wasm edge workers, `O(1)` `epoll`, zero-copy lockless `YamRing`, `AF_UNIX` `SCM_RIGHTS`, and stateful `YamFilter` firewall/NAT.
- **Zero-Trust Security &amp; Attestation:** Mandatory **YamGraph** capability monitor (delegation, attenuation, transitive revocation), `authd` (`Argon2id` + `/etc/yamos/shadow`), `YamSSH` (`:22`, Curve25519, ChaCha20-Poly1305, AES-256-GCM, SFTP v3), `mtls-admin` (`:8443`), SMEP/SMAP/UMIP/SSP/W^X/KASLR/PIE ASLR, Intel VT-d IOMMU DMA fault isolation, per-task `seccomp-lite`, ChaCha20-Poly1305 volume encryption, Ed25519 boot manifest &amp; `YAMOSYPKG3` verification, live OVMF Secure Boot, SHA-256 hash-chained `/var/log/audit.yamlog`, and **TPM 2.0** CRB/TIS measured boot (PCR `12–15`) + signed quotes.
- **Web, Databases, Docker &amp; Cloud Operations:** Multi-worker `YamWeb` (`HTTP/1.1`, `HTTP/2` ALPN `h2`, TLS 1.3, RFC 8555 `ACMEv2`, FastCGI, WebSocket, SSE, zero-downtime `SCM_RIGHTS` reload), `spid3rwebd` signed update pipeline (Ed25519 + SHA-256, redirects, chunked `.tar.gz`, offline bundle upload, automatic rollback), remote **Docker Engine** control plane (TCP/pinned-TLS, chunked/raw-stream log demux, hard C JSON safety scanner) + native **Local YamPods** (`/bin/yamctl`), **YSBASE** (`/bin/ysbased`) as the sole native database engine (pgwire v3 SQL on `:5432` + RESP2/RESP3 cache on `:6379`, multi-database isolation, `SERIAL` sequences, `STRICT`/`TURBO`/`CACHE`/`COLUMN` modes, and built-in phpMyAdmin-style workbench at `/admin/db-studio`), `/sbin/yamd`, `/bin/ypkg3` A/B rollback, `/bin/cloud-init`, `/bin/yaminstall`, `vmxnet3` + `yamguestd` (`make vmware-ova`), and signed SPDX 2.3 / CycloneDX 1.5 SBOMs.

## Documentation &amp; Honest Boundaries

YamOS separates verified runtime behavior from unfinished or intentionally excluded features. No test failure is masked in CI, and unsupported syscalls return explicit `-ENOSYS` (or `-ENODEV` on headless devices).

- [**Interactive Developer Reference (`docs/html/doc.html`)**](docs/html/doc.html) — Full breakdown of capabilities, non-goals, build setup, `/proc` endpoints, and the `0–168` syscall map.
- [**System Architecture (`docs/architecture.md`)**](docs/architecture.md) — Kernel layers, boot sequence, and HAL design (paired with [`docs/assets/svg/arch.svg`](docs/assets/svg/arch.svg)).
- [**Hardware Compatibility List (`docs/hcl.md`)**](docs/hcl.md) — Versioned PCI driver catalog and hardware certification scope.
- [**Known Issues (`docs/known-issues.md`)**](docs/known-issues.md) &amp; [**Stub Contract (`docs/stub-contract.md`)**](docs/stub-contract.md) — Explicit CI limits, architectural caveats, and `-ENOSYS` ledger.
- [**Subsystem Index (`docs/README.md`)**](docs/README.md) — Deep dives into memory management, YamFS, networking, Zero-Trust security, YamWeb, Cloud Ops, and Spid3r integration.

## Quick Start

**Requirements:** Linux / WSL2 / Docker with `gcc`, `nasm`, `make`, `xorriso`, `mtools`, `dosfstools`, `qemu-system-x86`, `ovmf`, `swtpm`, `tpm2-tools`, `virt-firmware`, `openssl`, `xxd`, `curl`, and `python3` (`cryptography`). Multi-arch verification also requires `gcc-aarch64-linux-gnu`, `gcc-riscv64-linux-gnu`, `qemu-system-arm`, and `qemu-system-misc` (all pre-installed in the repository [`Dockerfile`](Dockerfile)).

```bash
# 1. Fetch Limine + pinned FatFs source
make setup

# 2. Build vendored mbed TLS 3.6.2 (required at kernel link time)
git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
    --branch v3.6.2 --depth 1 --recurse-submodules
make PYTHON=python3 \
     CFLAGS='-O2 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
     -C third_party/mbedtls/library -j4

# 3. Build bootable ISO, launch headless QEMU, or emit cloud images
make iso
make run-serial-only
make vmware-ova             # Reproducible VMware OVA (VmxNet3 + SATA AHCI + streamOptimized VMDK)
make cloud-images
make sbom

# 4. Run focused or full verification gates
make analyze                # GCC -fanalyzer + inline-asm audit
make check-contracts        # Version, syscall ABI, manifest, stub, docs & PAL parity gate
make verify-sec-baseline          # Security foundation, seccomp/cap profiles & default-off invariants
make verify-vmware          # vmxnet3, backdoor mock gate, yamguestd, banner/QR & AHCI BIOS/UEFI
make verify-spid3rweb       # Signed updates, 302/chunked .tar.gz, 404 diagnostic, offline upload & rollback
make verify-tunnel          # WireGuard, pinned TLS, gateway red-team & seccomp confinement
make verify-docker          # Docker Engine TCP/pinned-TLS, log demux, safety blocks & Local YamPods
make verify-admin           # /admin dashboard, YamDB Studio, Spid3rWeb Apps & security checks
make verify-log             # Boot-log & service contract gate
make verify-smp             # SMP (4/8/16 CPUs), FD, TLB, futex & ld-yamos.so gate
make verify-mm              # 64 GiB vmemmap, PCP, demand paging & CoW leak gate
make verify-storage         # NVMe, VirtIO 1.2, YamFS & crash recovery gate
make verify-net             # Cloud NICs, 100k epoll, YamRing & YamFilter gate
make verify-security        # OVMF Secure Boot, TPM 2.0, VT-d, seccomp, YamSSH & mTLS gate
make verify-hw              # Swap/zram, ext4/JBD2, RAID-Z, AHCI, xHCI USB & ACPI AML
make verify-web             # YamWeb HTTP/1.1+h2+ACME, YSBASE SQL+RESP & PIT
make verify-net-scale       # IPv6, VLAN, WireGuard, BBRv2, QUIC/H3, LA57 & NUMA
make verify-cloud-ops       # yamd DAG, ypkg3 A/B rollback, YamPods & cloud-init
make verify-cloud-gate      # Installer + cloud publication + soak + NIC HCL + Multi-Arch
make verify-lts             # NO_HZ, kvm-clock, virtio-rng, cloud images & LTS cert
make verify-matrix          # BIOS/UEFI x SMP 1/2/4/8 x RAM x Block/NIC hardware matrix
make verify-fuzz            # Corpus & syscall/packet fuzz harnesses
```

See [`docs/build.md`](docs/build.md) for the complete target matrix, reproducible build instructions (`SOURCE_DATE_EPOCH`), and 24-hour soak profile (`make soak-24h`).

## Contributing &amp; Security

- **Kernel Constraints:** Ring-0 C code must stay pure integer (`-mno-sse -mno-sse2 -mno-80387 -mno-mmx -mno-red-zone -mcmodel=kernel`), warning-free under `-Wall -Wextra -Werror -DYAM_LOCKDEP`, with zero masked test failures (`|| true`). Changes touching the sibling Spid3r compiler toolchain must follow [`AGENTS.md`](AGENTS.md).
- **Vulnerability Disclosure:** Please report security issues privately rather than opening a public issue. Security guarantees and environment boundaries are documented in [`docs/known-issues.md`](docs/known-issues.md).

## License

YamOS is open-source software licensed under the [MIT License](LICENSE).
