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
- `pit_uptime_ms()` still advances in 10 ms steps, so `ping` still reports
  `<1ms`. That is unrelated and unchanged.

Affects `src/cpu/acpi.c` (type 2 parsing), `src/cpu/apic.c`
(`ioapic_set_isa_irq`), `src/kernel/main.c`.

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

### `sys_rename()` on FAT32 copies through the heap

`sys_rename()` reads the whole file into a `kmalloc` buffer, writes it to the new
path, then unlinks the old one. It fails for any file larger than the heap, and
a failure between write and unlink loses the file. FatFs offers `f_rename`,
which would be atomic and directory-capable.

Left alone deliberately: nothing in-tree exercises `SYS_RENAME`, and changing it
would have shipped untested behaviour.

### No service dependency ordering or supervision

Services start in table order. `net-init` must come before `dhcpd` because of
position, not because anything enforces it. A crashed service stays dead; there
is no restart policy.

## Accounting and cosmetic bugs

### `ls` can duplicate entries on a mount-point path

`mount_child_at` double-counts when a path is also a mount point, so a listing
can show the same entry twice.

### DMA zone `free_pages` over-reports

`alloc_pages` is summed per cell, double-counting split parents. The allocator is
correct; the number `mem` prints for the DMA zone is optimistic.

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
- **Demand paging, swap, journaling.** Mappings are backed at map time; there is
  no page replacement.
- **SMP load balancing.** Scheduling decisions are per-CPU.
- **ACPICA / `_S5` evaluation.** The sleep type is hardcoded to the two values
  QEMU accepts, not read from the DSDT.
- **USB, I2C, SPI, SATA/AHCI.** No drivers at all as of plan2 Phase 0. Storage is
  virtio-blk only; there is no path to a USB stick, an SMBus device or a SATA
  disk.

## Environment constraints

- **RDRAND is absent on QEMU's `qemu64` CPU model.** Anything using it must guard
  on `cfg_cpu_has_rdrand` or take an Invalid Opcode (#6) panic.
- **The persistent volume must exceed 65525 clusters.** FatFs classifies by
  cluster count, so a 32 MiB image is rejected outright — see
  [filesystem.md](filesystem.md#why-the-volume-is-40-mib).
- **`kprintf` has no precision specifier.** `%.8s` prints the literal `%.8s`.

## Branch state

`lwip-port` is stage 1: lwIP is linked and `lwping` uses it, but all real traffic
still goes through the native stack. It is not merged into `main`, and the
native `tcp.c`/`udp.c` and the six `yn_*` call sites remain.
