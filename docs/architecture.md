# Architecture

YamOS is an x86_64 kernel that boots into a server console. It is not Linux and
not a Unix clone: the scheduler, the physical memory manager, the VFS, the
TCP/IP stack, the service manager, the package manager and the shell are all
implemented in this tree.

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
        userspace: /bin/* ELFs, ring 3
  ─────────────────────────────────────────────
   syscall entry (src/cpu/syscall.c, 77 handlers)
  ─────────────────────────────────────────────
   kernel services     shell · init/PID 1 · ypkg · httpd · telnetd
  ─────────────────────────────────────────────
   subsystems          sched · mem · vfs · net · ipc · nexus (YamGraph)
  ─────────────────────────────────────────────
   drivers             virtio-net · e1000 · virtio-blk · PCI · serial · PIT/HPET/RTC
  ─────────────────────────────────────────────
   arch                GDT · IDT · LAPIC · IO-APIC · SMP · ACPI · TSC
  ─────────────────────────────────────────────
   bootloader          Limine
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

## What this kernel is not

- No SMP load balancing beyond what `smp_init()` sets up; scheduling decisions
  are per-CPU.
- No demand paging, no swap, no filesystem journaling.
- No security boundary between kernel and a compromised root shell — `root` is
  uid 0 by special case, not by capability model enforcement.
- No POSIX process model: `fork`/`exec` exist as a minimal ABI for the probes,
  not as a general facility.
