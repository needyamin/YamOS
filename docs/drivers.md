# Drivers

Everything here is first-party except where noted. Drivers are bound after PCI
enumeration in boot step 9 — see [architecture.md](architecture.md#boot-order).

## Bus and enumeration

| File | Role |
| --- | --- |
| `src/drivers/bus/pci.c` | PCI config space, BARs, capability walk (MSI/MSI-X) |
| `src/drivers/core/driver_manager.c` | Driver registration and binding |
| `src/drivers/bus/api.c` | The USB/I2C/SPI entry points |

`pci_init()` enumerates, then `driver_manager_init()` plus
`driver_bind_pci_inventory()` match drivers to the inventory.

**Port-I/O inline asm must use the `"d"` (DX) constraint, never `"Nd"`.** binutils
2.39+ rejects immediates above 255, so `"Nd"` fails to assemble on any port
number that is not tiny. This bit `pci.c` and `nexus/types.h`.

### I2C and SPI are stubs

```c
void i2c_init(void) { kprintf_color(0xFF888888, "[BUS] I2C core ready\n"); }
void spi_init(void) { kprintf_color(0xFF888888, "[BUS] SPI core ready\n"); }
void i2c_read(...)      { /* all arguments cast to void */ }
void spi_transfer(...)  { /* all arguments cast to void */ }
```

The boot log says `ready` and nothing is there. There are no I2C or SPI
controllers, no drivers, and the transfer functions discard their arguments.
This is the clearest case in the tree of a log line overstating reality — see
[known-issues.md](known-issues.md).

## Block storage

| File | Role |
| --- | --- |
| `src/drivers/block/block.c` | `block_device_t` registry, read/write dispatch |
| `src/drivers/block/virtio_blk.c` | virtio-blk over the modern PCI transport |
| `src/drivers/block/ahci.c` | SATA/AHCI |

`block_init()` registers the layer; `ahci_init_all()` and
`virtio_blk_init_all()` probe. The persistent FAT32 volume is `vd0` on
virtio-blk in every probe script, launched with:

```
-device virtio-blk-pci,drive=vd0,disable-modern=on
```

`disable-modern=on` matters: the driver speaks the legacy virtio interface.

`block_dump()` prints the inventory at boot, and `mounts` in the shell shows
which device backs which mount.

## Network

`src/drivers/net/e1000.c` — Intel e1000 with TX/RX descriptor rings, link
status, and a statistics block behind `ifconfig`/`net`. The receive path is
polled, not interrupt-driven, because IO-APIC delivery is broken. Read
[networking.md](networking.md) before touching the ring code — the
`e1000_rx_lock` rule there is the difference between working and hanging
silently.

## Timers

| File | Role | Status |
| --- | --- | --- |
| `src/drivers/timer/pit.c` | PIT channels 0/2 | Programs fine; **IRQ0 never arrives** |
| `src/drivers/timer/hpet.c` | HPET base from ACPI | Initialised, not used for scheduling |
| `src/drivers/timer/rtc.c` | CMOS RTC | Working; backs `date` and `get_fattime` |

The actual tick is the **LAPIC timer on vector `0x20`**, started by
`apic_timer_start(100)`. The PIT is only a calibration reference for the TSC and
the PIT counter is used as a wall-clock source (`pit_uptime_ms()`), which moves
in 10 ms steps.

## Display

`src/drivers/video/framebuffer.c` — a linear framebuffer with a built-in bitmap
font (`src/lib/font.c`). This is text output only; there is no graphics API left
after the server pivot.

## Input

| File | Role | Status |
| --- | --- | --- |
| `src/drivers/input/keyboard.c` | PS/2 | Registers for IRQ1, which never arrives — **decorative** |
| `src/drivers/input/evdev.c` | Input event device | Registry only |

Console input works through **COM1**. `sendkey` in QEMU does nothing.

## USB

`src/drivers/usb/` implements xHCI probing (`xhci_probe_all()` walks the PCI
inventory for an xHCI controller and maps BAR0), a core layer, and HID. It is
real probing code, but no probe script attaches a USB device, so treat USB HID
as **not verified** rather than working.

## AI accelerator

`src/drivers/ai/ai_accel.c` is a compute-device abstraction: tensor descriptors
with dtype/shape/stride, page-backed tensor allocation, and a job queue exposed
to userspace through `SYS_AI_TENSOR_ALLOC`, `SYS_AI_TENSOR_FREE`,
`SYS_AI_SUBMIT_JOB`, `SYS_AI_WAIT_JOB`, `SYS_AI_DEVICE_QUERY`.

What actually executes:

| Op | Implementation |
| --- | --- |
| `AI_OP_RELU` | Integer-domain sign-bit mask on F32 data — no FPU in the kernel path |
| `AI_OP_ADD` | Real element-wise I32 add |
| **everything else** | **Falls through to `default:`, sets `JOB_DONE`, and computes nothing** |

That last row is a genuine defect: `AI_OP_MATMUL`, `AI_OP_CONV2D` and the rest
are declared in the op enum, accepted by `SYS_AI_SUBMIT_JOB`, and reported as
successfully completed while doing no work. The source comment says
`/* Unimplemented ops marked as done (no-op) */`. It should set `JOB_ERROR`.
This is listed in [known-issues.md](known-issues.md) rather than quietly
described as "acceleration".

There is no GPU, NPU or DMA backend — `devices[0]` is the CPU itself,
registered with `compute_units = 1`.

## Serial

`src/drivers/serial/serial.c` — 16550-compatible COM1. It is initialised first
of anything, so a failure before the framebuffer still produces output. It is
also the only working input device.

## Files

| Path | Role |
| --- | --- |
| `src/drivers/bus/pci.c` | PCI enumeration, BARs, MSI capabilities |
| `src/drivers/bus/api.c` | USB/I2C/SPI entry points (I2C/SPI are stubs) |
| `src/drivers/core/driver_manager.c` | Driver registration and binding |
| `src/drivers/block/` | Block layer, virtio-blk, AHCI |
| `src/drivers/net/e1000.c` | NIC |
| `src/drivers/timer/` | PIT, HPET, RTC |
| `src/drivers/video/framebuffer.c` | Text framebuffer |
| `src/drivers/input/` | PS/2 keyboard (decorative), evdev |
| `src/drivers/usb/` | xHCI, core, HID |
| `src/drivers/ai/ai_accel.c` | Tensor/job framework |
| `src/drivers/serial/serial.c` | COM1 |
