# Architecture

YamOS is an x86_64 kernel that boots into a server console. It is not Linux and
not a Unix clone: the scheduler, the physical memory manager, the VFS, the
TCP/IP stack, the service manager, the package manager and the shell are all
implemented in this tree. x86_64 CPU/MMU/IRQ code sits behind an architecture
HAL (`src/arch/arch.h`), and the same tree carries freestanding AArch64 and
RISC-V 64 bootstrap kernels (`src/arch/aarch64/`, `src/arch/riscv64/`) that
bring QEMU `virt` machines up to an interactive serial shell.

Three things are not:

| Component | What it supplies | Where it comes from |
| --- | --- | --- |
| Limine | Boot protocol, framebuffer, HHDM, RSDP, memory map | `limine-git/`, not vendored |
| mbed TLS 3.6.2 | The TLS client only | `third_party/mbedtls` (gitignored, manual) |
| FatFs R0.16 | FAT32/exFAT on-disk format | `third_party/fatfs` (gitignored, fetched by `make setup`) |
| libgcc | Compiler runtime helpers (64-bit division etc.) | Toolchain |

Everything between the bootloader handoff and the shell prompt is first-party.

## Layering

```
        userspace: /bin/* ELFs, ring 3 (Spid3r AOT + C + /lib/ld-yamos.so)
  ─────────────────────────────────────────────────────────────────────
   syscall entry (src/cpu/syscall.c, SYS_MAX=169: 147 handlers, 4 -ENOSYS, 18 reserved)
  ─────────────────────────────────────────────────────────────────────
   kernel services     shell · init/PID 1 · ypkg · httpd · telnetd (off)
   ring-3 services     authd · yamssh · mtls-admin · yamd · yamweb · ysbased
  ─────────────────────────────────────────────────────────────────────
   subsystems          sched (EEVDF/NO_HZ) · mem (buddy/PCP/CoW) · vfs/YamFS · net/YamFilter · ipc/YamRing · nexus (YamGraph)
  ─────────────────────────────────────────────────────────────────────
   drivers             virtio-net/blk/scsi/rng · ena · gvnic · e1000 · nvme · PCIe/MSIx · serial · PIT/HPET/RTC
  ─────────────────────────────────────────────────────────────────────
   arch HAL            src/arch/arch.h vtable (mmu/irq/timer/halt/poweroff/serial)
   x86_64              GDT · IDT · LAPIC/x2APIC · IO-APIC · SMP · ACPI · TSC · IOMMU (src/arch/x86_64/)
   aarch64 (bootstrap) PL011 · GICv3 · ARM generic timer · 4-level 4 KiB MMU · PSCI (QEMU virt)
   riscv64 (bootstrap) SBI console/timer/SRST · Sv39 paging · S-mode timer IRQ (QEMU virt)
  ─────────────────────────────────────────────────────────────────────
   bootloader          Limine (BIOS + UEFI) on x86_64; arm64 Image / OpenSBI on QEMU virt
```

The kernel is a single address space built with `-nostdlib`,
`-mno-sse -mno-red-zone -mcmodel=kernel`. `-Werror` applies to first-party code
only; vendored objects (FatFs, lwIP, mbed TLS) are compiled with their own flags
so their warnings cannot block a build.

## Boot order

`src/kernel/main.c` runs this sequence. The numbered banners it prints in serial output do not match the comment numbering in the file — trust this list.

1. **Early console.** `serial_init()` first, so a failure before the framebuffer
   still reaches COM1. Everything after this is mirrored to serial.
2. **Limine revision check.** A base-revision mismatch halts rather than
   continuing into undefined struct layouts.
3. **Framebuffer.** `fb_init()` from the Limine framebuffer response. Absence is
   a warning, not a failure — the system is console-first.
4. **CPU.** `gdt_init(0)`, `idt_init()`, `cpuid_init()`, `tsc_init()`,
   `security_init()`.
5. **Memory.** `vmm_init(hhdm_offset)` then the PMM from the Limine memory map.
   The HHDM offset is required; without it the kernel panics.
6. **Interrupt topology.** `acpi_init()` → `apic_init()` → `ioapic_init()` →
   `hpet_init()`, then `percpu_init(0,0)`, `smp_init()`, `syscall_init()`.
7. **YamGraph.** `yamgraph_init()` and the `pmm`/`vmm`/`heap` nodes.
8. **Self-tests**, then the version banner (`YAMOS_VERSION_LINE`).
9. **Drivers.** `pit_init(100)`, `keyboard_init()`, `app_registry_init()`, then
   — unless safe mode is on — PCI enumeration, block devices, bcache, VFS,
   IPC, net, installer, evdev.
10. **Scheduler.** `sched_init()`, `sched_install_timer()`, `cgroup_init()`,
    `oom_init()`, `power_init()`; with preemption enabled,
    `apic_timer_start(100)` and `sched_enable()`.
11. **PID 1.** `sched_spawn("init", init_task, ...)` — see [services.md](services.md).

`g_yamboot_safe` short-circuits step 9. It exists so a driver fault can be
isolated by booting without the driver stack.

## Where the interesting decisions live

- **Console first.** The kernel REPL is the primary interface, on VTTY 0 and
  mirrored to COM1. See [shell.md](shell.md).
- **One persistent volume.** A single FAT32 block device backs `/home`, `/var`,
  `/usr/local` and `/etc/yamos` through subtree aliases rather than four
  filesystems. See [filesystem.md](filesystem.md).
- **Kernel objects are graph nodes.** Resources are nodes, access is a
  permissioned edge, and IPC is a channel over that graph. See
  [yamgraph.md](yamgraph.md).
- **Polling, not interrupts, for the network.** The NIC is driven by
  `net_poll()` from inside the callers that need it. IO-APIC routing now works
  (the MADT override table was being ignored — see
  [known-issues.md](known-issues.md)), so this is a design choice rather than a
  workaround: a polled driver cannot deadlock against the reply path that
  re-enters it.
- **TLS in the kernel.** mbed TLS is linked into the kernel rather than run in a
  userspace daemon, because there is no full userspace TLS stack. See
  [tls.md](tls.md).

## Architecture HAL & multi-arch bootstrap

Architecture-specific CPU, MMU, interrupt, timer and power code is described by
a single vtable, `arch_hal_t`, in `src/arch/arch.h` (`name`, `page_size`,
`page_shift`, `phys_bits`, `virt_bits`, `early_init`, `cpu_init`, `mmu_init`,
`irq_init`, `timer_init`, `timer_ticks`, `irq_enable/disable/save/restore`,
`halt`, `poweroff`, `reboot`, `serial_putc`, `cpu_id`, `cpu_count`). The kernel
selects the active implementation with `arch_hal()`; `src/arch/x86_64/` holds
the x86_64 backend (`g_x86_64_hal`) and the former `src/cpu/*` headers remain as
forwarding shims so existing includes keep working. The boot log prints
`[ARCH] HAL active: x86_64 (page=4096 shift=12 phys_bits=52 virt_bits=48)`.

The AArch64 and RISC-V 64 ports are freestanding bootstrap kernels built from
`src/arch/common/mini_arch.h` (shared FDT parser + serial shell) and verified
on QEMU `virt` by `make verify-arch`:

| Port | Boot path | Bring-up | Gate markers |
| --- | --- | --- | --- |
| `aarch64` | arm64 Linux Image header (64-byte header, `text_offset=0x80000`), EL1 entry with DTB in `x0` | DTB parse, 4-level 4 KiB MMU (1 GiB blocks: device @0x0, normal @0x40000000), GICv3 distributor/redistributor/ICC system registers, ARM generic timer PPI 30 at 100 Hz, PSCI `SYSTEM_OFF` | `dtb magic=0xd00dfeed`, `mmu: 4-level 4KiB tables enabled`, `gicv3: ... sre=ready`, `timer: freq=...Hz tick=100Hz ppi=30` |
| `riscv64` | OpenSBI S-mode payload at `0x80200000` (`a0`=hart, `a1`=DTB) | DTB parse, Sv39 gigapage identity map (device @0x0, RAM @0x80000000), SBI TIME timer at 100 Hz with S-mode timer interrupt trap handler, SBI SRST shutdown | `dtb magic=0xd00dfeed`, `mmu: Sv39 gigapage tables enabled`, `timer: freq=10000000Hz tick=100Hz sbi-time` |

Both shells accept `help`, `uname`, `arch`, `echo`, `mem`, `ticks`, `uptime`
and `halt`/`reboot`.

## Implemented vs. Deferred Scope

| Capability | Status in `1.1.0` | Notes / Owner |
| --- | --- | --- |
| Multi-core EEVDF scheduler + tickless `NO_HZ` | Implemented | Per-CPU RB-trees, 256-CPU affinity, LLC idle work-stealing, `lapic-oneshot`/`tsc-deadline` |
| Demand paging, CoW, 2 MiB huge pages, PCID/TLB shootdowns | Implemented | `src/mem/` + `madvise(MADV_FREE)` + OOM reaper |
| Persistent filesystems | Implemented | `YamFS` CoW B+tree + snapshots/rollback, FatFs R0.16 FAT32, `ramfs`, `procfs`, `devfs`, `initrd` |
| Zero-trust remote access & dynamic ELF | Implemented | Ring-3 `authd` (`Argon2id`), `yamssh` (port `22`), `mtls-admin` (port `8443`), `/lib/ld-yamos.so`, Ed25519 manifest |
| Syscall/stub honesty contract | Enforced | See [stub-contract.md](stub-contract.md) and `tools/ci/check_kernel_contracts.py` |
| Full POSIX DAC (`uid`/`gid`/`0777` modes) & control-plane gating | Implemented | `src/fs/vfs.c`, `src/nexus/graph.c`, `src/cpu/syscall.c` (`make verify-security`) |
| Swap / `zram`, MGLRU, multi-disk YamFS RAID, `ext4`/JBD2 | Implemented | `zram0` LZ4-lite compressed swap + optional disk swap, MGLRU page aging, YamFS mirror/RAID-Z pools with scrub/rebuild, ext4 rw + JBD2 (`make verify-hw`) |
| IPv6/ICMPv6/NDP/SLAAC/DHCPv6, 802.1Q VLAN, WireGuard `wg0`, pluggable TCP CC + BBRv2, QUIC/HTTP/3 + Wasm workers | Implemented | `src/net/ipv6.c`, `src/net/wireguard.c`, `src/net/tcp.c`, `src/os/lib/netp9/{quic_h3,wasm_mini}.c`; `make verify-net-scale` |
| `/proc/metrics` latency histograms + trace ring, periodic active-CPU balancer, LA57 paging, SRAT/SLIT NUMA | Implemented | `src/kernel/metrics.c`, `src/sched/sched.c`, `src/mem/vmm.c`, `src/mem/pmm.c`, `src/arch/x86_64/acpi.c`; `make verify-net-scale` (default + `la57=on` + 2-node NUMA) |
| AHCI/SATA, USB xHCI, I2C/SPI/GPIO, ACPI AML, `/dev/fb0` I/O | Implemented (x86_64) | AHCI SATA + xHCI USB MSC/HID with hotplug, low-speed bus frameworks, bounded ACPI AML thermal/battery/power button, `/dev/fb0` (`make verify-hw`) |
| `aarch64`/`riscv64` ports | Implemented (QEMU `virt` bootstrap) | Device-tree parsing, MMU (4-level 4 KiB on AArch64, Sv39 on RISC-V 64), interrupt controller + 100 Hz timer IRQ, serial shell, PSCI/SBI poweroff; `make verify-arch` (`scripts/probes/boot/multiarch_smoke_probe.py`, 27 checks). The x86_64 kernel services, filesystems and userland remain x86_64-only — see [known-issues.md](known-issues.md) |

See [known-issues.md](known-issues.md) for current caveats and [stub-contract.md](stub-contract.md) for every `-ENOSYS` entry.
