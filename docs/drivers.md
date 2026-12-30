# Drivers

Everything here is first-party except where noted. Drivers are bound after PCI
enumeration in boot step 9 — see [architecture.md](architecture.md#boot-order).

## Bus and enumeration

| File | Role |
| --- | --- |
| `src/drivers/bus/pci.c` | PCI config space, BARs, capability walk (MSI/MSI-X) |
| `src/drivers/core/driver_manager.c` | Driver registration and binding |

`pci_init()` enumerates, then `driver_manager_init()` plus
`driver_bind_pci_inventory()` match drivers to the inventory. Four built-in
records remain: `e1000`, `vga-framebuffer`, `virtio-blk`, `virtio-blk-modern`,
`nvme`, `ahci`, `xhci`.

**Port-I/O inline asm must use the `"d"` (DX) constraint, never `"Nd"`.** binutils
2.39+ rejects immediates above 255, so `"Nd"` fails to assemble on any port
number that is not tiny. This bit `pci.c` and `nexus/types.h`.

### Low-speed buses and USB

`src/drivers/bus/{i2c,spi,gpio}.c` implement controller-registration frameworks
with capability-gated `SYS_BUS_CTL` and `/dev/i2c0`, `/dev/spi0`, `/dev/gpio0`
ioctls. A built-in simulated EEPROM controller keeps the I2C path exercisable
on QEMU machines without a physical SMBus.

`src/drivers/usb/xhci.c` drives USB 3.0 xHCI controllers (PCI `0C:03:30`):
command/transfer/event rings, root-port reset and enumeration, control
transfers, USB Mass Storage Bulk-Only Transport (SCSI INQUIRY / READ CAPACITY /
READ(10) / WRITE(10)) exposed as `usb0`, and boot-protocol HID keyboard/mouse
feeding evdev and the console keyboard buffer. `SYS_BUS_CTL HOTPLUG_POLL`
services HID interrupt transfers and attaches/detaches devices without
panicking. Verified by `make verify-hw` (qemu-xhci + usb-storage + usb-kbd,
with monitor-driven unplug/replug).

## Block storage

| File | Role |
| --- | --- |
| `src/drivers/block/block.c` | `block_device_t` registry, read/write dispatch |
| `src/drivers/block/virtio_blk.c` | virtio-blk, **legacy/transitional PCI transport only** |

`block_init()` registers the layer; `virtio_blk_init_all()` probes. The
persistent FAT32 volume is `vd0` on virtio-blk in every probe script, launched
with:

```
-device virtio-blk-pci,drive=vd0,disable-modern=on
```

`disable-modern=on` matters: the driver speaks the legacy interface (IO BAR0,
`VIRTIO_PCI_QUEUE_NOTIFY` at 0x10). A `0x1042` modern device is *detected* and
logged as `modern PCI transport not enabled yet` — it is not driven. Enabling
that transport was added later in [cloud-storage-yamfs.md](cloud-storage-yamfs.md).

**SATA/AHCI.** `src/drivers/block/ahci.c` binds PCI
`01:06:01` AHCI HBAs, resets the controller, walks the implemented-port bitmap,
programs per-port command list / FIS receive / command-table DMA memory, issues
ATA IDENTIFY DEVICE, READ/WRITE DMA EXT and FLUSH CACHE EXT, and registers each
SATA disk as `ahci0`, `ahci1`, ... `ahci_hotplug_poll()` handles attach and
surprise removal (I/O on a detached port fails cleanly with `-1`). Verified on
q35 with `ide-hd` attached to the built-in ich9-ahci in `make verify-hw`.

`block_dump()` prints the inventory at boot, and `mounts` in the shell shows
which device backs which mount.

## Network

Two drivers, one seam. `src/net/net.h` defines `net_interface_t`, which carries
`name`, `send`, `poll`, `link_up` and two optional introspection hooks
(`stats`, `status_word`); `net_init()` walks a probe table
(`virtio-net` then `e1000`) and the first driver that binds fills that struct.
**Nothing above the driver layer names a NIC** — not the stack, not `ip link`,
not the boot banner — so a virtio-net boot and an e1000 boot print the same
screens with different numbers.

`src/drivers/net/virtio_net.c` — legacy/transitional virtio-net
(`1af4:1000`), the device the target hardware list names. Two virtqueues
(0 = RX, 1 = TX), IO BAR0, polled, no mergeable buffers, no offload. Two
details are load-bearing and both fail silently:

* **The 10-byte `virtio_net_hdr` prefixes every buffer in both directions**
  without `MRG_RXBUF`. Skip it on RX and every frame is parsed 10 bytes early;
  skip it on TX and the wire sees two bytes of garbage.
* **The ring is laid out for the device's QueueSize (256), not for the
  descriptors we post (64 RX / 32 TX).** The device derives the `avail` address
  as `base + 16 * QueueSize`, so a shrunk ring reads as empty — the card goes
  completely silent with no error anywhere. Posting a subset is fine; sizing
  the ring smaller is not.

`src/drivers/net/e1000.c` — Intel e1000 with TX/RX descriptor rings, link
status, and a statistics block behind `ifconfig`/`net`. The receive path is
polled, not interrupt-driven, which is a deliberate choice rather than a
workaround — see the `e1000_rx_lock` rule. Read
[networking.md](networking.md) before touching the ring code — the
`e1000_rx_lock` rule there is the difference between working and hanging
silently. The virtio RX walk has the same shape: `vnet_poll()` holds no lock
across `net_receive()` and is re-entrancy-guarded by a depth counter instead.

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
| `src/drivers/input/keyboard.c` | PS/2 | **Working** — IRQ1 → GSI 1 → vector 33, proven by `make verify-irq` |
| `src/drivers/input/evdev.c` | Input event device | Registry only |

Console input is COM1 first, PS/2 second: `shell_read_char()` checks
`keyboard_has_key()` before falling back to `serial_read_char()`. Both work.

`make verify-irq` (`scripts/probes/boot/keyboard_irq_probe.py`) is the proof, and it is the only
probe that presses a key. It boots with a monitor socket, types `ver` with
QEMU's `sendkey`, and requires the shell to print the version back. `verify-log`
cannot cover this — nothing presses a key there, so a routed-but-silent IRQ1 and
a working keyboard look identical in that log.

The boot line reads the IO-APIC entry back rather than assuming:

```
[KBD] PS/2 keyboard ready: IRQ1 -> GSI 1, vector 33
```

## Serial

`src/drivers/serial/serial.c` — 16550-compatible COM1. It is initialised first
of anything, so a failure before the framebuffer still produces output. It is
also the only working input device.

## Files

| Path | Role |
| --- | --- |
| `src/drivers/bus/pci.c` | PCI enumeration, BARs, MSI capabilities |
| `src/drivers/core/driver_manager.c` | Driver registration and binding |
| `src/drivers/block/` | Block layer, virtio-blk (legacy transport) |
| `src/drivers/virtio/virtio_pci.h` | Legacy virtio PCI transport shared by blk and net |
| `src/drivers/net/virtio_net.c` | NIC (virtio-net, legacy transport) |
| `src/drivers/net/e1000.c` | NIC (Intel e1000) |
| `src/drivers/timer/` | PIT, HPET, RTC |
| `src/drivers/video/framebuffer.c` | Text framebuffer |
| `src/drivers/input/` | PS/2 keyboard (no IRQ delivery), evdev |
| `src/drivers/serial/serial.c` | COM1 |
