<p align="center">
  <a href="master_plan.html">
    <img src="https://img.shields.io/badge/YamOS-v0.6.0%20%E2%86%92%20v1.0-FF2D20?style=for-the-badge&amp;labelColor=1C1917" alt="YamOS Version">
  </a>
</p>

<h1 align="center">YamOS</h1>

<p align="center">
  <strong>A Spid3r-Native Cloud Server Operating System for x86_64</strong><br>
  Engineered from first principles across C11, NASM, and the Spid3r programming language for AWS EC2 (Nitro), Google Cloud (GCE), Proxmox VE, and KVM VPS environments.
</p>

<p align="center">
  <a href="master_plan.html"><img src="https://img.shields.io/badge/Phases%200--3-28%2F28%20Verified-16A34A?style=flat-square" alt="Phases 0-3 Complete"></a>
  <a href="docs/architecture.md"><img src="https://img.shields.io/badge/Arch-x86__64%20(EEVDF%20%C2%B7%20SMP)-1C1917?style=flat-square" alt="Arch x86_64"></a>
  <a href="docs/phase3-selfhost-jit.md"><img src="https://img.shields.io/badge/Toolchain-Spid3r%20Stage--3%20%2B%20W%5EX%20JIT-FF2D20?style=flat-square" alt="Spid3r Stage-3 Selfhost"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-78716C?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <a href="#about-yamos"><strong>About</strong></a> &nbsp;·&nbsp;
  <a href="#system-architecture"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#verified-capabilities"><strong>Verified Capabilities</strong></a> &nbsp;·&nbsp;
  <a href="#v10-cloud-roadmap"><strong>Roadmap</strong></a> &nbsp;·&nbsp;
  <a href="#quick-start"><strong>Quick Start</strong></a> &nbsp;·&nbsp;
  <a href="#documentation"><strong>Documentation</strong></a> &nbsp;·&nbsp;
  <a href="#security-vulnerabilities"><strong>Security</strong></a>
</p>

---

## At a Glance

| Verified Gates | Boot Services | AOT Parity | Spid3r Examples | CLI Telemetry |
| :---: | :---: | :---: | :---: | :---: |
| **28 / 28** | **8 / 8** | **76 / 76** | **25 / 25** | **7 / 7** |
| Phases 0–3 exit gates | Supervised by PID 1 | Conformance pass | End-to-end pass | `--json` probes pass |

---

## About YamOS

YamOS is an original `x86_64` operating system kernel and server platform — not a Linux fork and not a Unix clone. Everything between the bootloader handoff and userland execution — the EEVDF scheduler, zone-aware cell physical memory manager with O(1) 4 KiB page caching, VFS, TCP/IP stack, `YamGraph` capability resource graph, ELF64 dynamic linker (`/lib/ld-yamos.so`), service manager, and `ypkg` signed package system — is implemented directly in this repository.

YamOS follows a strict **3-Tier Execution Architecture**:

| Tier | Domain | Language / Profile | Guarantee |
| :--- | :--- | :--- | :--- |
| **Tier A** `~15%` | Interrupt stubs, `SYSCALL`/`SYSRET`, context switches, PMM/VMM, locks, DMA/IRQ | Pure-integer C11 + NASM (`-mno-sse -mcmodel=kernel`) | Zero floating-point or GC; verified under `-Wall -Wextra -Werror -DYAM_LOCKDEP` |
| **Tier B** `~10%` | Kernel helpers, filters, storage/network policy engines | Spid3r `--profile=kernel` (`x86_64-unknown-yamos`) | Zero-GC, zero red-zone, zero SSE/AVX; static object audit enforced in `Makefile` |
| **Tier C** `~75%` | Compilers, VMs, system CLIs, web/DB services, cloud agents | Managed Spid3r AOT + `.matrixc` VM + `jit-x86` | `W^X` memory safety, `SEC-B` Ed25519 pins, `libyam_pal.a` runtime |

> [!IMPORTANT]
> **Engineering Honesty Policy** — Every capability marked **Verified** below is backed by real bounded QEMU boot and regression probes with zero `|| true` masking. Planned v1.0 cloud capabilities are explicitly separated in [`master_plan.html`](master_plan.html) and [`docs/known-issues.md`](docs/known-issues.md).

---

## System Architecture

![YamOS System Architecture: 3-tier execution split, verified Phases 0-3 layers alongside planned Phases 4-11 cloud drivers, YamFS, YamGC 3.0, and YamWeb/DB stack](docs/architecture.svg)

<p align="center">
  <sub>Interactive roadmap and design metrics: <a href="master_plan.html">master_plan.html</a> &nbsp;·&nbsp; Subsystem narrative: <a href="docs/architecture.md">docs/architecture.md</a> &nbsp;·&nbsp; Current gaps: <a href="docs/known-issues.md">docs/known-issues.md</a></sub>
</p>

---

## Verified Capabilities

Phases **0 through 3** (`28 / 28` tasks and exit gates) are implemented and verified end-to-end inside QEMU:

- **SMP & Process ABI** (`Phase 0–1`) — Multi-core AP startup (`4 / 8 / 16` CPUs tested, `256`-CPU `x2APIC` design), RB-tree EEVDF runqueues, dynamic radix FD tables (`50,000` FDs, `20,000` torture threads with `leak_delta=0`), 12-bit PCID IPI TLB shootdowns, CoW `fork`/`execve`, `/lib/ld-yamos.so` dynamic linking + `PT_TLS`, symbolicated panic stack unwind, and calibrated TSC monotonic clock (`80.51 ppm` drift). → [`boot-and-cpu.md`](docs/boot-and-cpu.md) · [`scheduler.md`](docs/scheduler.md)
- **Memory Management** (`Phase 0 & 3`) — Zone-aware quad-tree PMM (`DMA` / `DMA32` / `NORMAL`) fronted by an O(1) 1 MiB-carved 4 KiB page cache (`PMM_PAGE_CACHE_MARKER`) with `pmm_audit_zones()` invariants, guard-paged stacks, slab/heap allocators, and bounce-buffered user I/O (`sys_read_user`/`sys_write_user`) for strict `LOCKDEP` ordering. → [`memory.md`](docs/memory.md)
- **First-Class Spid3r PAL & Ring-0 Dialect** (`Phase 2`) — `x86_64-unknown-yamos` cross-compilation sysroot (`crt0.o`, `libyam_pal.a`, `libspid3r_lang.a`, `yamos.ld`), `stdlib/yamos.matrix`, Ring-3 `XSAVE`/`AVX2` + `FXSAVE` fallback across 8 cores, `/dev/urandom` ChaCha20 CSPRNG, `spid3r_khelper.o` (`--profile=kernel`, `0` SSE/red-zone/GC), and **76/76** AOT conformance parity. → [`phase2-spid3r-pal.md`](docs/phase2-spid3r-pal.md)
- **Self-Hosted Spid3r, Tier-1 `jit-x86` & `.matrixc` Execution** (`Phase 3`) — Native `/usr/bin/spid3r` and `/usr/bin/spvm` passing **25/25** Spid3r examples; kernel `SYS_EXECVE` `binfmt` dispatch for `.matrixc` (`SPID3R`) and `#!` shebangs; offline Stage-3 `spid3r-self.matrixc` self-compilation via kernel `binfmt` (`5,795,127` bytes, `MATCH=1`); strict `W^X` (`RW -> RX`) + `YAM_PERM_EXEC` native x86-64 JIT (`1.84x` on `fib`, `2.51x` on `loops`) with `--sandbox` fallback. → [`phase3-selfhost-jit.md`](docs/phase3-selfhost-jit.md)
- **Cryptographic Runtime & Package Integrity** (`Phase 3`) — Pure-integer (`-mno-sse`) RFC 8032 Ed25519 + SHA-512 kernel keyring (`SYS_KEYRING_VERIFY`) enforcing `SEC-B` pinning (`SPID3R_RUNTIME_REQUIRE_PIN=1`), rejecting 1-byte library or signature tampering with exit `4` (`error[corrupt]`) + `[SEC-AUDIT]`, plus ECDSA P-256 `YAMOSYPKG2` packages. → [`ypkg.md`](docs/ypkg.md)
- **Native Spid3r AOT CLI Telemetry Suite** (`Phase 3`) — Standalone Ring-3 binaries (`yps`, `ytop`, `ynet`, `ymem`, `ylog`, `yconf`, `yamtool`) supporting `--json` structured output over offset-aware `/proc/*` (`procfs_read_at`), `/etc/yamos`, `/var/log`, and `SYS_SCHED_INFO`.
- **Server Services & Networking** (`Baseline`) — PID 1 supervising 8 services (`net-init`, `dhcpd`, `syslog`, `cron`, `httpd :80`, `telnetd :2323` TLS 1.3 via mbed TLS 3.6.2, `shell`, `boot-probes`) over unified `virtio-net`/`e1000` seam, persistent FatFs `FAT32`, and ACPI FADT S5 poweroff. → [`networking.md`](docs/networking.md) · [`tls.md`](docs/tls.md)

---

## v1.0 Cloud Roadmap

Tracking **4 / 12 Phases** (`28 / 77` engineering checkpoints) complete toward the cloud-ready **v1.0 Spid3r Server OS** release (`x86_64` for AWS EC2 Nitro, GCP GCE, Proxmox, and KVM):

| Phase | Scope | Target | Status |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Truth Pass, PMM Audit, Atomic `f_rename()`, Clock & Panic Backtrace | Baseline Integrity | **Verified** · `make verify-p0` |
| **Phase 1** | 256-CPU `x2APIC` EEVDF, Radix FDs, PCID Shootdown, `ld-yamos.so` + `PT_TLS` | SMP & POSIX ABI | **Verified** · `make verify-p1` |
| **Phase 2** | `x86_64-unknown-yamos`, `libyam_pal.a`, `--profile=kernel`, `XSAVE`/`AVX2` | Spid3r PAL & Ring-0 | **Verified** · `make verify-p2` |
| **Phase 3** | `/usr/bin/{spid3r,spvm}`, `.matrixc`/`#!` `binfmt`, `SEC-B` Ed25519, Stage-3, `jit-x86`, 7 CLI tools | Self-Hosting & JIT | **Verified** · `make verify-p3` |
| **Phase 4** | Sparse 64 TiB `vmemmap`, PCP per-CPU allocator, `#PF` demand paging | Cloud RAM Scaling | Planned |
| **Phase 5** | Kernel-cooperative **YamGC 3.0** (`SYS_MADVISE`, `IoBuf`) + cgroup v2 / PSI | `< 2 ms` P99 GC | Planned |
| **Phase 6** | PCIe ECAM/MSI-X, Modern VirtIO 1.2, **PCIe NVMe**, POSIX VFS & **YamFS CoW** | Cloud Storage | Planned |
| **Phase 7** | NAPI/RSS, `YamRing` + `epoll`, CUBIC TCP, `YamFilter`, **AWS ENA**, **Google gVNIC** | Cloud Networking | Planned |
| **Phase 8** | Mandatory `YamGraph` syscall gate, Argon2id `authd`, **YamSSH**, KASLR/SMEP/SMAP | Cloud Security | Planned |
| **Phase 9** | **YamWeb** (HTTP/1.1+2 + ACME auto-TLS), SQLite, PostgreSQL 16, MySQL 8.4, `DbPool` | Web & Databases | Planned |
| **Phase 10** | `yamd` PID 1, `ypkg v3` atomic A/B rollbacks, `YamPods`, `cloud-init`, focused `musl` DB ABI | Cloud Ops | Planned |
| **Phase 11** | Full 24h cloud/QEMU chaos & failover soak suite (AWS Nitro, GCE, Proxmox, KVM) | v1.0 Release Gate | Planned |

*Multi-architecture ports (`aarch64`, `riscv64gc`), rack NICs (`ixgbe`, `i40e`, `igb`, `r8169`), USB xHCI, AHCI, RAID-Z, HTTP/3, LA57/NUMA/zram, and SBC targets live in the **Post-1.0 Backlog** inside [`master_plan.html`](master_plan.html).*

---

## Quick Start

**Host build requirements:** Linux / WSL2 / Docker (`yamos-build`) with `gcc`, `nasm`, `xorriso`, `mtools`, `qemu-system-x86_64`, `ovmf`, `xxd`, `curl`, and `python3`.

```bash
# 1. Fetch Limine + pinned FatFs R0.16 source
make setup

# 2. Build vendored mbed TLS 3.6.2 static libraries (gitignored in third_party/)
git clone https://github.com/Mbed-TLS/mbedtls.git third_party/mbedtls \
    --branch v3.6.2 --depth 1 --recurse-submodules
make PYTHON=python3 \
     CFLAGS='-O2 -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0' \
     -C third_party/mbedtls/library -j4

# 3. Build bootable ISO & launch QEMU
make iso               # Outputs build/yamkernel.iso (pure-integer Ring-0, -Werror -DYAM_LOCKDEP)
make run               # Boot with QEMU display
make run-serial-only   # Headless COM1 serial console
```

### Strict Verification Gates

Every verification target runs bounded QEMU instances, inspects real serial/network telemetry, and fails non-zero on any `PANIC`, `Kernel EXCEPTION`, `[LOCKDEP]`, or missing assertion:

```bash
make verify-log          # Boot + 8/8 services + PMM stress audit + TLS + DHCP (NIC=e1000|virtio-net)
make verify-tls          # Live TLSv1.3 AES-256-GCM handshake on port 2323 (e1000)
make verify-tls-virtio   # Live TLSv1.3 handshake on virtio-net
make verify-irq          # Proves PS/2 IRQ1 keyboard delivery via QEMU monitor
make verify-p0           # VFS dedup, atomic cross-dir S5 persistence, TSC drift, panic backtrace
make verify-p1           # -smp 4/8/16 EEVDF, 50k FDs, PCID shootdown, ld-yamos.so + 20k thread torture
make verify-p2           # Ring-0 object audit, AVX2/XSAVE + FXSAVE fallback, 76/76 Spid3r AOT parity
make verify-p3           # W^X/Ed25519 gate, 25/25 examples, .matrixc/#! binfmt, Stage-3, jit-x86, 7 CLI tools
```

Full target reference in [`docs/build.md`](docs/build.md).

---

## Documentation

Subsystem manuals live in [`docs/`](docs/README.md) and are maintained strictly against live verified code:

| Document | Subsystem Covered |
| :--- | :--- |
| [`architecture.md`](docs/architecture.md) | 3-tier split, 11-step boot sequence, first-party vs. vendored code |
| [`build.md`](docs/build.md) | Toolchain setup, `Makefile` targets, verification gates, vendoring rules |
| [`boot-and-cpu.md`](docs/boot-and-cpu.md) | Limine handoff, GDT/IDT/ISR, x2APIC + IO-APIC, SMP, `SYSCALL`, TSC, `XSAVE` |
| [`acpi.md`](docs/acpi.md) | ACPI table parsing, FADT, S5 poweroff |
| [`memory.md`](docs/memory.md) | Zone PMM + O(1) 4 KiB page cache, VMM `W^X`/CoW/PCID, heap, slab, OOM |
| [`scheduler.md`](docs/scheduler.md) | RB-tree EEVDF scheduler, threads, futexes, cgroups, wait queues |
| [`filesystem.md`](docs/filesystem.md) | VFS mount promotion, FatFs port, `procfs_read_at`, ELF64/`binfmt`, `bcache` |
| [`networking.md`](docs/networking.md) | Unified NIC seam (`virtio-net` / `e1000`), ARP/IP/ICMP/UDP/TCP, DHCP, DNS, sockets |
| [`tls.md`](docs/tls.md) & [`remote-access.md`](docs/remote-access.md) | mbed TLS 3.6.2 client/server, port 80 `httpd`, port 2323 TLS console |
| [`phase2-spid3r-pal.md`](docs/phase2-spid3r-pal.md) | `x86_64-unknown-yamos` sysroot, `libyam_pal.a`, `--profile=kernel`, `76/76` conformance |
| [`phase3-selfhost-jit.md`](docs/phase3-selfhost-jit.md) | Native `spvm`/`spid3r`, `binfmt`, `SEC-B` Ed25519 pins, Stage-3, `jit-x86`, 7 CLI tools |
| [`ypkg.md`](docs/ypkg.md), [`shell.md`](docs/shell.md), [`services.md`](docs/services.md) | Signed packages, REPL commands, PID 1 service manager, `/etc/yamos` |
| [`yamgraph.md`](docs/yamgraph.md), [`drivers.md`](docs/drivers.md), [`probes.md`](docs/probes.md) | `YamGraph` capabilities/channels, device drivers, QEMU verification harnesses |
| [`known-issues.md`](docs/known-issues.md) & [`roadmap.md`](docs/roadmap.md) | Open hardware/security gaps & historical roadmap |

---

## Repository Layout

| Path | Responsibility |
| :--- | :--- |
| `src/kernel/` | `main.c` boot pipeline, REPL shell, `ksyms`, panic unwind, `spid3r_khelper.matrix` |
| `src/cpu/` | GDT/IDT/ISR, `x2APIC`/IO-APIC, SMP, `CPUID`/`XSAVE`, TSC, ACPI/S5, `syscall.c` |
| `src/sched/` | EEVDF RB-tree scheduler, wait queues, cgroups, user-mode transitions |
| `src/mem/` | Zone PMM + O(1) 4 KiB page cache, VMM (`W^X`/CoW/PCID), heap, slab, OOM |
| `src/fs/` | VFS mount promotion, FatFs port, ELF64/`binfmt` (`.matrixc` + `#!`), `initrd`, `bcache` |
| `src/crypto/` & `src/security/` | Pure-integer RFC 8032 Ed25519 + SHA-512 kernel keyring (`SEC-B` pin verification) |
| `src/net/` | Network stack, DHCP, DNS, HTTPS, mbed TLS 3.6.2 port & TLS 1.3 console listener |
| `src/nexus/` | `YamGraph` resource graph, capabilities (`YAM_PERM_EXEC`), IPC channels |
| `src/drivers/` | PCI bus, `virtio-net`, `e1000`, `virtio-blk`, COM1, PIT/HPET/RTC, PS/2, framebuffer |
| `src/os/` | PID 1, services (`ypkg`, `httpd`, `telnetd`), offset-aware `procfs`, `ld-yamos.so`, `libyam_pal.a`, Spid3r CLI utilities (`src/os/apps/cli/`) |
| `scripts/` & `tools/` | Bounded QEMU verification probes (`p0..p3`, `verify_log`, `tls`, `irq`), `ypkg` signing tools |
| `AGENTS.md` & `master_plan.html` | Strict cross-repo Spid3r sync rules & interactive v1.0 cloud roadmap tracker |

---

## Contributing

1. Keep Ring-0 strictly pure integer (`-mno-sse -mno-sse2 -mno-80387 -mno-mmx -mno-red-zone -mcmodel=kernel`) and warning-free under `-Wall -Wextra -Werror -DYAM_LOCKDEP`.
2. Any task modifying the sibling `spid3r` toolchain (`../spid3r`) must follow [`AGENTS.md`](AGENTS.md) and update `spid3r`'s protection ledgers and tests in the same change.
3. Never mask test failures (`|| true`): keep all verification targets (`verify-log` through `verify-p3`) green after final edits and update `docs/` + `master_plan.html` accurately.

---

## Security Vulnerabilities

Report security issues via a private GitHub Security Advisory rather than a public issue. Documented trade-offs live in [`docs/known-issues.md`](docs/known-issues.md):

- **Current TLS Console Scope:** Port `2323` (`telnetd`) enforces TLSv1.3 server authentication, but still grants shell access before client-certificate mutual auth (planned retirement in Phase 8 when `YamSSH` lands).
- **Mandatory Keyring & `W^X`:** `SYS_MMAP`/`SYS_MPROTECT` strictly deny `PROT_WRITE | PROT_EXEC`, `YAM_PERM_EXEC` gates JIT emission, and `SEC-B` Ed25519 + SHA-512 runtime manifest pinning is active via `SYS_KEYRING_VERIFY`.
- **Full Syscall Graph Gate:** `YamGraph` permission edges actively gate `SYS_JIT_CAP` and IPC channels today; mandatory enforcement across every syscall arrives in Phase 8.

---

## License

YamOS is open-source software licensed under the [MIT License](LICENSE).
