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

## Security-relevant (Resolved in Phase 8)

### Fixed in Phase 8 (`P8-4`): `telnetd` disabled by default; `YamSSH` + `/bin/mtls-admin` ship authenticated remote access

`telnetd` is disabled by default in `/etc/yamos/services.conf` (`port 2323` refused on boot; `make verify-tls` / `verify-tls-virtio` / `verify-p7` enable it explicitly on demand for TLS bridge regression). Primary remote access is Ring-3 Spid3r `/bin/yamssh` on port `22` (Curve25519 KEX, `chacha20-poly1305@openssh.com` + `aes256-gcm@openssh.com`, password + Ed25519 pubkey auth via `authd`, PTY/exec UID drop, SFTP v3) alongside `/bin/mtls-admin` on port `8443` enforcing `MBEDTLS_SSL_VERIFY_REQUIRED` against `/etc/yamos/admin-ca.crt`. Port 80 (`httpd`) remains plaintext by design — it serves a read-only status page.

### Fixed in Phase 8 (`P8-3`): `Argon2id` + `/etc/yamos/shadow` via Ring-3 `authd`

`authd` (`src/os/apps/authd.matrix`) is auto-started at boot, stores password hashes (`Argon2id`), TOTP secrets, and Ed25519 SSH keys in `/etc/yamos/shadow` (protected by `YAM_CAP_SHADOW`), and `/etc/yamos/passwd` is scrubbed to `x:x`.

### Fixed in Phase 8 (`P8-1`, `P8-2`): YamGraph gates security-sensitive syscalls

`src/nexus/{graph.c,capability.c}` and `src/cpu/syscall.c` enforce `YAM_CAP_*` grants (`-EPERM` when revoked) with hierarchical delegation/attenuation and transitive generation invalidation, verified by `/bin/p8-redteam-test` (`P8_REDTEAM PASS all=5`) and `/bin/spid3r-p8-test`.

### Fixed in Phase 9 (`P9-1`..`P9-GATE`): stdio FD reservation, pipe EOF on zombie exit, multi-worker `EPOLL_CTL_DEL`, and non-blocking upstream reads

- `fd_alloc()` now delegates to `fd_alloc_from(file, 3)` (`src/fs/vfs.c`) so files/sockets never silently hijack console FDs `0..2`, and libc `printf()`/`puts()` write to FD `1` via `SYS_WRITE_FD` so `dup2` pipe redirection captures child output.
- `sched_exit_current()` closes open FDs (`vfs_task_close_fds(cur)`) immediately on task exit (`src/sched/sched.c`) instead of deferring FD teardown until parent `waitpid()`, preventing `pipe_read` / `waitpid` deadlocks in `popen`-style `yam_pal_exec_as()`.
- Multi-worker `EPOLL_CTL_DEL` (`src/fs/poll.c`) removes shared TCP watches from `direct_watches` and verifies both `ep_idx` and `watch_idx` before clearing `g_tcp_ep_chunks`.
- Blocking `tcp_recv()` loops `1,000,000` spins before returning `0`; long-lived HTTP/ACME upstream clients (`yamweb.matrix`) switch upstream FDs to non-blocking mode and parse `Content-Length` cleanly.

## Remaining Architectural & Environment Limitations

### Phase 11 CI environment notes (TCG vs KVM, bounded soak, offline cloud images)

- **Tickless timer & PV clocksource under QEMU TCG**: QEMU software emulation (`verify-p11`) does not expose `CPUID.01H:ECX.tsc-deadline` or `KVMKVMKVM`, so `make verify-p11` verifies `lapic-oneshot` + HPET tickless `NO_HZ` (`ap1_hz=0.00/s`, `suppressed=104`, `vrng=160B`, `csprng=PASS`), while `IA32_TSC_DEADLINE` (`0x6E0`) and `kvm-clock` compile in and activate automatically on KVM/hardware advertising those CPUID leaves.
- **Bounded CI soak vs. 24-hour soak**: `make verify-p11` runs a bounded 8-second CI soak (`/bin/cloud-soak --soak-secs 8`, `126` iterations, `max_stw_us=3163`), while `make soak-24h` / `/bin/cloud-soak --duration 86400` provides the full 24-hour certification profile.
- **Cloud image verification scope**: `make cloud-images` builds and locally boot-verifies `ec2-nitro` (`.raw`/`.vmdk` on NVMe), `gce` (`.tar.gz` sparse `disk.raw` on VirtIO-SCSI), `proxmox` (`.qcow2` on VirtIO-SCSI), and `kvm` (`.qcow2` + `yamos-nocloud-seed.iso` on VirtIO-Blk) in QEMU; live cloud account uploads (`aws ec2 import-image`, `gcloud compute images import`) require external credentials and are not executed in offline Docker CI.

### Phase 9 HTTP throughput measurement environment

`make verify-p9` verifies zero-downtime `SCM_RIGHTS` worker reloads (`ok=36 errs=0`, `0` 5xx/timeouts across `gen=1 -> gen=2`) under QEMU TCG software emulation (`36.5 req/s` in `verify-p9`); bare-metal `50k+` RPS / `10 Gbps` NIC saturation benchmarks require non-emulated hardware or KVM execution outside the CPU-bound container.

### UEFI Secure Boot live OVMF boot in build container

`scripts/uefi_secureboot.py` generates PK/KEK/DB X.509 + `.esl` blobs and exercises PE32+ Authenticode signing + unsigned/tampered/rogue rejection on `BOOTX64.EFI`, while inside `yamos-build:latest` `OVMF_CODE.fd` is absent (`ovmf_present=False`), so live OVMF firmware enforcement is not exercised in CI.

### `ypkg` ECDSA development key alongside Ed25519 `YAMOSYPKG3`

`YAMOSYPKG3` manifests enforce Ed25519 signatures against the pinned boot/ypkg keyring (`P8-6`), while `tools/ypkg/dev-signing-key.pem` (ECDSA P-256) remains in the tree for reproducible `YAMOSYPKG2` dev packaging; production builds must rotate both keys out-of-tree.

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

### Fixed in Phase 10 (`P10`): Chroot `f->path` statting, `kmalloc(4096)` bucket refill & `SIGKILL` signal delivery

- **Chroot double-prefixing on open FDs**: `sys_fstat()`, `vfs_file_get_for_mmap()`, `vfs_write_at_offset()`, and `vfs_file_identity()` previously passed host-canonical `f->path` back into `sys_stat()`/`sys_stat_unlocked()`, prepending `task_t.root_dir` a second time inside jailed `YamPods`. Routed through `sys_stat_abs()` / `sys_stat_abs_unlocked()`.
- **`kmalloc(4096)` leak in `bucket_refill()`**: `4096 + sizeof(bucket_hdr_t)` exceeds one `4096 B` page, leaving `count = 0` and leaking a page per call under heavy `YamFS` writes; `bucket_refill()` now allocates `align_up(stride * 4, PAGE_SIZE)`.
- **Fatal signal delivery & sleep queue aliasing**: `deliver_pending_signals()` now yields permanently via `sched_exit_current()` + halt loop, `tcp_accept()` checks pending signals, `sys_kill()` removes waiters from `sleep_head`, and `task_t.reap_next` is separated from `wait_next`.
- **`MAP_SHARED` fork CoW & PID namespace `fork()`**: Shared file mappings promote in-place on write after `fork()`, and `sys_fork()` returns `child->vpid` inside PID namespaces (`pid_ns_id > 0`).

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

- **Client certificates on port 2323 `telnetd` (historical).** `telnetd` is disabled by default (`services.conf`); authenticated remote management uses `/bin/yamssh` (port `22`) and `/bin/mtls-admin` (port `8443` with `MBEDTLS_SSL_VERIFY_REQUIRED`).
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
