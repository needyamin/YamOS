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

### I2C and SPI print "ready" and do nothing

```c
void i2c_init(void) { kprintf_color(..., "[BUS] I2C core ready\n"); }
void spi_init(void) { kprintf_color(..., "[BUS] SPI core ready\n"); }
void i2c_read(...)     { /* every argument cast to void */ }
void spi_transfer(...) { /* every argument cast to void */ }
```

No controllers, no drivers, and the transfer functions discard their arguments.
The boot log claims two subsystems are ready when neither exists. This is the
clearest violation of the project's own rule in the tree today.
`src/drivers/bus/api.c`.

### The AI accelerator reports success for operations it does not implement

`SYS_AI_SUBMIT_JOB` accepts `AI_OP_MATMUL`, `AI_OP_CONV2D` and friends, and
`ai_accel.c` falls through to:

```c
default:
    /* Unimplemented ops marked as done (no-op) */
    break;
...
j->state = JOB_DONE;
```

So an unimplemented operation reports **completed** while computing nothing.
Only `AI_OP_RELU` (an integer-domain sign-bit mask) and `AI_OP_ADD` (I32
element-wise) do real work, and `devices[0]` is the CPU itself — there is no GPU,
NPU or DMA backend.

It should set `JOB_ERROR` instead of `JOB_DONE`. Not yet fixed.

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

### `src/net/tls.c` is a legacy scaffold

`cert_store_ready()`, `tls_service_ready()`, `tls_probe_host()` predate the real
HTTPS client in `https.c`. Nothing in `ypkg` uses it.

## Not implemented at all

- **Client certificates.** The TLS console authenticates the *server* only;
  `MBEDTLS_SSL_VERIFY_NONE` means any client that completes a handshake gets the
  console. Console login is still the only thing between a client and a shell.
- **Demand paging, swap, journaling.** Mappings are backed at map time; there is
  no page replacement.
- **SMP load balancing.** Scheduling decisions are per-CPU.
- **ACPICA / `_S5` evaluation.** The sleep type is hardcoded to the two values
  QEMU accepts, not read from the DSDT.
- **USB HID.** `xhci_probe_all()` is real probing code, but no probe script
  attaches a USB device, so treat HID as unverified rather than working.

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
