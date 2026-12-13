# Known Issues

Read this before trusting anything else in these docs. Everything below is
current, verified against the tree, and sorted by how likely it is to bite you.

This project has a rule against describing behaviour the boot log does not show.
Where the log does show something that is not true, that is listed here as a
defect, not as a feature.

## Broken hardware paths

### Fixed: "IO-APIC interrupt delivery does not work" was wrong

This page used to say the redirection entries programmed correctly and the
interrupt was never delivered, and concluded that IO-APIC delivery was broken.
That conclusion was wrong, and it survived for months because nothing measured
it — the evidence was a keyboard that did not respond.

The real cause: **ISA IRQs are not wired to the pin their number suggests.**
Firmware publishes Interrupt Source Override entries in the MADT to say so — on
every PC, ISA IRQ0 (the PIT) sits on **GSI 2**, because the 8259 cascade
occupies the low pins. `ioapic_set_irq(1, 33, 0)` programmed pin 1 by number and
ignored the table. The entry read back perfect and nothing was wired to it.

The parser handled MADT types 0 (LAPIC), 1 (IO-APIC) and 5 (LAPIC address) but
not type 2 (Interrupt Source Override). QEMU's own MADT, now that it is parsed:

```
override: ISA IRQ0  -> GSI 2   flags=0x0
override: ISA IRQ5  -> GSI 5   flags=0xd
override: ISA IRQ9  -> GSI 9   flags=0xd
override: ISA IRQ10 -> GSI 10  flags=0xd
override: ISA IRQ11 -> GSI 11  flags=0xd
```

Measured, not assumed: arming pin 0 delivered **0** interrupts, arming pin 2
delivered **6098**. `irq test` now reports 10 interrupts per 100 ms on the
resolved GSI, which is exactly 100 Hz.

**What this changes:**

- **The PS/2 keyboard works.** IRQ1 was always on GSI 1, so the keyboard was
  never the broken part — the console simply never had a reason to read it.
  `make verify-irq` types `ver` through QEMU's monitor and requires the shell to
  echo the answer. Console input is still COM1 *first*, but no longer COM1 only.
- **IRQ0 is now routable.** Nothing routes it yet: the tick is still the LAPIC
  timer on vector `0x20`, which is simpler and works. Do not assume a PIT tick
  until something arms GSI 2 on purpose.
- **Fixed in Phase 0 (`P0-5`)**: `pit_uptime_ms()` and `SYS_CLOCK_GETTIME` now
  read the calibrated nanosecond clocksource (invariant TSC when advertised,
  HPET MMIO 100 MHz counter fallback on `qemu64`), and `ping` reports
  microsecond-precision RTT (`time=X.YYYms`).

Affects `src/cpu/acpi.c` (type 2 parsing), `src/cpu/apic.c`
(`ioapic_set_isa_irq`), `src/kernel/main.c`.

## Build system traps

### Fixed: a header edit did not rebuild anything that included it

The Makefile's object rule was `$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c` with no header
prerequisites, so editing a struct in a header left every dependent `.o` stale.
Adding `name` ahead of `send` in `net_interface_t` made `ip_send()` read the
`name` slot and call it: RIP landed on `0xffffffff800b05d0`, which is the address
of the literal string `"e1000"`, and the page fault read
`Error 0x11, CR2 == RIP` — an *instruction fetch* into `.rodata`. It looks
exactly like a driver bug and it is not one.

`-MMD -MP` plus an `-include` of the generated `.d` files fixes it: touching
`src/net/net.h` now rebuilds 22 objects instead of 0. The `-include` must stay at
the **end** of the Makefile, or the first rule inside a `.d` file becomes the
default goal and `make` builds one object and stops; `.DEFAULT_GOAL := all` is
pinned for the same reason.

### Fixed: legacy virtio device IDs are not `0x1000 + type`

Modern (virtio 1.0+) IDs *are* linear — `0x1040 + type`, net `0x1041`, block
`0x1042`. Legacy IDs are not: net is `0x1000` but block is `0x1001`, even though
block's type number is 2. Deriving them arithmetically is off by one, so the
virtio-net probe matched the **block disk**, wrote `FAILED` into its status
register and reset it mid-boot. The IDs are now named constants
(`VIRTIO_LEGACY_ID_NET` / `VIRTIO_LEGACY_ID_BLOCK`), and `virtio_net_init()`
additionally refuses any device whose PCI class is not `0x02`, so a future ID
mistake fails loudly instead of taking a disk offline.

### Fixed: a virtqueue sized smaller than the device's QueueSize is silently dead

The ring layout is `desc[QueueSize]`, then `avail`, then `used`, and the device
derives the `avail` address from **its own** QueueSize. Sizing the ring to the
64 descriptors the driver actually posts put `avail` 3 KiB before where the
device looks, so the device saw an empty queue: no TX ever left the card and no
RX ever completed, with no error printed anywhere. Posting a subset of
descriptors is legal; shrinking the ring is not. The log line now prints both
numbers — `ring=256/256 desc=64/32` — so a mismatch is visible at boot.



## Log lines that overstate reality

### Removed in plan2 Phase 0 (2026-12-13)

Four subsystems used to print success while doing nothing. All four are gone
from the tree; git history keeps them.

| Was | What the log said | Why it went |
| --- | --- | --- |
| `src/drivers/bus/api.c` (I2C/SPI) | `[BUS] I2C core ready` / `[BUS] SPI core ready` | No controllers, no drivers; `i2c_read`/`spi_transfer` discarded every argument |
| `src/drivers/ai/ai_accel.c` | `JOB_DONE` for `AI_OP_MATMUL`, `AI_OP_CONV2D` and everything else | `default:` case reported success for unimplemented ops; nothing in userspace called it |
| `src/drivers/usb/` | `[USB] Initializing XHCI USB stack...` | `[XHCI] No XHCI controller found` on every boot — nothing to bind |
| `src/drivers/block/ahci.c` | nothing (it never found a controller) | Every QEMU line puts the disk on virtio-blk, so it was never on a tested path |

`SYS_AI_*` (50-55) are reserved and unhandled; the numbers were deliberately not
reused. See [drivers.md](drivers.md) for the current inventory.

## Security-relevant

### Port 2323 is TLS, but still unauthenticated

`telnetd` bridges the connection straight to the console session. Since Phase 7
Stage C the transport is TLS (see [tls.md](tls.md)) and a plaintext client is
refused, so the console is no longer readable on the wire and the server is
authenticated by certificate. **What TLS does not do is authenticate the
client**: there is no client certificate and no login requirement before the
bridge, so anyone who can reach the port and complete a handshake still gets a
shell. Lab-only; do not expose it. Port 80 (`httpd`) remains plaintext by
design — it serves a read-only status page.

### Password stretching is weak

`SHA-256(salt || password)` plus 4096 SHA-256 rounds. Not Argon2, scrypt or
PBKDF2-HMAC. This is a documented accepted trade-off, not an oversight, but it is
well below current guidance.

### YamGraph does not gate syscalls

The graph, its edges and permission checks are real and inspectable via `graph`,
but authorisation decisions in `login`/`useradd`/`service` use the boolean
`admin` flag from `/etc/yamos/passwd`. `root` is uid/gid 0 by special case. The
capability model is not the enforcement boundary yet.

## Architectural gaps

### `authd` exists but is not started

`src/os/apps/authd.c` is present and not auto-started, so `login`, `useradd` and
`passwd` read `/etc/yamos/passwd` **directly** instead of going through it. The
intended IPC boundary is not real. This is the most significant layering gap.

### Fixed in Phase 0 (`P0-2`): `sys_rename()` uses atomic `f_rename()` & zero-copy FAT32 I/O

`sys_rename()` wraps FatFs `f_rename()` in `src/fs/fatfs_port/fatfs.c`, and
`vfs_do_read()` / `sys_write()` use direct `fatfs_read_at()` / `fatfs_write_at()`
without whole-file `kmalloc` copies. Verified by `/bin/rename-test` (64 KiB
cross-directory rename + `renameat`, plus `--persist-write` / `--persist-verify`
across an ACPI S5 QEMU power cycle).

### No service dependency ordering or supervision

Services start in table order. `net-init` must come before `dhcpd` because of
position, not because anything enforces it. A crashed service stays dead; there
is no restart policy.

## Resolved Phase 0 Accounting, Diagnostic & CI Items

### Fixed in Phase 0 (`P0-3`): `mount_child_at` duplicate directory entries

`sys_readdir()` deduplicates synthetic mount children against native directory
entries across `FS_RAMFS`, `FS_INITRD`, and `FS_FAT32` (streaming via
`fatfs_readdir_index()`), verified by `p0_vfs_dedup` across `/`, `/mnt`, `/etc`,
`/etc/yamos`, and `/usr`.

### Fixed in Phase 0 (`P0-1`): DMA zone `free_pages` over-reporting

Usable memory ranges are split at `ZONE_DMA_LIMIT` and `ZONE_DMA32_LIMIT` so no
root cell straddles two zones, and `zones[z].free_pages` is updated strictly on
leaf `CELL_FREE <-> CELL_USED` transitions. Verified by `pmm_audit_zones()` and
the 1,000-cycle split/merge stress test in `pmm_self_test()`.

### Fixed in Phase 0 (`P0-4`, `P0-6`): `kprintf` precision, panic unwinder & strict CI

- `kvsnprintf()` implements full flags, width (`*`), precision (`.*`, `%.Ns`),
  and length modifiers (`hh`/`h`/`l`/`ll`/`z`/`t`). `klog` uses lockless per-CPU
  staging, and panics unwind RBP frames resolved against Limine's `.symtab`.
- `make verify-log` runs `scripts/verify_log.py` with zero `|| true` masking and
  emits JSON + JUnit XML reports in `build/report-*.{json,xml}`.

## Resolved Phase 1 SMP, Process Table & Dynamic ELF ABI Items

- **P1-1 / P1-2 (AP scheduling, x2APIC & EEVDF RB-tree)**: Per-CPU GDT/TSS/syscall stacks (`percpu_alloc_ap`), strict ascending lockdep (`-DYAM_LOCKDEP`), `ACPI_MAX_CPUS=256`, MADT type 9 x2APIC MSR support, intrusive red-black EEVDF runqueues (`src/sched/rbtree.c`), and hierarchical work-stealing saturation across `-smp 8` and `-smp 16` (2,048 threads verified in `3.5s` by `/bin/p1-smp-test`).
- **P1-3 (Slab FDs & intrusive children)**: Refcounted 2-level radix `files_struct_t` scaling past `50,000` simultaneously polled FDs (`YAM_RLIMIT_NOFILE`), slab `pipe_t`, intrusive child/sibling lists + `O(1)` PID hash lookup, and `1,000` forked/reaped processes verified by `/bin/p1-fd-test`.
- **P1-4 (Refcounted `mm_struct`, PCID & TLB shootdowns)**: `mm_struct_t` with 12-bit PCID pool, synchronous batched `APIC_VEC_TLB` shootdowns (deadlock-free `cli`/poll loop under lockdep), VMA-splitting `mprotect()`, and `PMM` `CELL_POOL_SIZE=65530` + `O(1)` free verified across 100,000 SMP ops + 64 CoW forks by `/bin/p1-tlb-test`.
- **P1-5 (`exit_group`, 256-bucket futex & POSIX signals)**: Thread-group teardown (`SYS_EXIT_GROUP`), 256-bucket futex supporting `WAIT`/`WAKE`/`REQUEUE`/`CMP_REQUEUE`/`WAIT_BITSET`/`WAKE_BITSET` + nanosecond timeouts + `SYS_SET_ROBUST_LIST` (`FUTEX_OWNER_DIED`), and `SYS_SIGALTSTACK`/`yam_ucontext_t`/`sigreturn` verified by `/bin/p1-proc-test`.
- **P1-6 (`/lib/ld-yamos.so`, `PT_TLS` & PIC libc)**: First-party `/lib/ld-yamos.so` + `/lib/libc.so` supporting `PT_INTERP`, Variant II `PT_TLS` (`SYS_ARCH_PRCTL` `FS_BASE`, `TPOFF64`/`DTPMOD64`/`DTPOFF64`, `__tls_get_addr`), `.init_array`/`.fini_array`, and `dlopen`/`dlsym`/`dlclose` verified under SMP by `/bin/dyn-test`, and 20 cycles x 1,000 threads + CoW + dynamic ELF gate verified with 0 leak delta by `/bin/p1-gate-torture`.

### None of the boot-log "initialized" lines are capability proofs

A boot line of the form `[X] ... initialized` reports that a driver was *found
and programmed*, which is not the same as the device working. `[KBD]` now says
`ready: IRQ1 -> GSI 1, vector 33` because it reads the IO-APIC entry back and
the routing is verifiable; other lines have no such check. Treat an
`initialized` in the boot log as "the driver ran" until a probe says otherwise.

## Not implemented at all

- **Client certificates.** The TLS console authenticates the *server* only;
  `MBEDTLS_SSL_VERIFY_NONE` means any client that completes a handshake gets the
  console. Console login is still the only thing between a client and a shell.
- **Swap and journaling.** Anonymous `mmap` pages demand-fault on `#PF`, but there is no swap-out or page replacement.
- **Full ACPI AML (`_S5`) interpreter.** Poweroff uses FADT `PM1a_CNT_BLK` / DSDT scan rather than a full ACPICA AML evaluator.
- **USB, I2C, SPI, SATA/AHCI.** No drivers at all as of plan2 Phase 0. Storage is
  virtio-blk only; there is no path to a USB stick, an SMBus device or a SATA
  disk.

## Environment constraints

- **RDRAND is absent on QEMU's `qemu64` CPU model.** Anything using it must guard
  on `cfg_cpu_has_rdrand` or take an Invalid Opcode (#6) panic.
- **The persistent volume must exceed 65525 clusters.** FatFs classifies by
  cluster count, so a 32 MiB image is rejected outright — see
  [filesystem.md](filesystem.md#why-the-volume-is-40-mib).

## Branch state

`lwip-port` is stage 1: lwIP is linked and `lwping` uses it, but all real traffic
still goes through the native stack. It is not merged into `main`, and the
native `tcp.c`/`udp.c` and the six `yn_*` call sites remain.
