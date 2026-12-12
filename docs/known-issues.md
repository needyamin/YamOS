# Known Issues

Read this before trusting anything else in these docs. Everything below is
current, verified against the tree, and sorted by how likely it is to bite you.

This project has a rule against describing behaviour the boot log does not show.
Where the log does show something that is not true, that is listed here as a
defect, not as a feature.

## Broken hardware paths

### IO-APIC interrupt delivery does not work

The redirection entries program correctly — `ioapic_redir_lo(0)` reads back
`0x22`, unmasked, vector 33, destination LAPIC 0 — and the PIT counter runs. But
**neither IRQ0 nor IRQ1 is ever delivered.**

Consequences:

- **Console input is COM1 only.** QEMU's `sendkey` does nothing.
  `keyboard_init()` registering for IRQ1 is decorative.
- **Timekeeping is the LAPIC timer on vector `0x20`**, not the PIT. Do not
  re-add an IRQ0 route and expect a tick.
- `pit_uptime_ms()` advances in 10 ms steps, so `ping` always reports `<1ms`.
  It is a reachability check, not a latency measurement.

Affects `src/cpu/apic.c`, `src/drivers/timer/pit.c`.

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

`[KBD] PS/2 Keyboard initialized` and similar lines report that a controller was
*found and programmed*, not that input works. IO-APIC delivery is dead in this
build, so IRQ1 never arrives and the keyboard cannot deliver a keystroke; the
console is COM1-only. Phase 0 made the keyboard line say so instead of implying
otherwise. Treat every `initialized` in the boot log as "the driver ran".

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
