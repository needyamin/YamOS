/* ============================================================================
 * YamKernel — USB 3.0 xHCI Host Controller Driver
 * ============================================================================
 * Phase 8 t4: xHCI command / transfer / event rings, root-port enumeration,
 * USB Mass Storage Bulk-Only Transport (SCSI READ/WRITE CAPACITY) exposed as
 * a block device ("usb0", ...), and USB HID boot-protocol keyboard / mouse
 * feeding evdev + the console keyboard buffer. Hotplug attach and surprise
 * removal are handled by xhci_poll() without panicking.
 * ============================================================================ */
#ifndef YAM_DRIVERS_XHCI_H
#define YAM_DRIVERS_XHCI_H

#include <nexus/types.h>

/* Probe all xHCI controllers on the PCI bus and enumerate attached devices. */
void xhci_init_all(void);

/* Drain event ring, service HID interrupt transfers, handle hotplug/removal. */
void xhci_poll(void);

/* Telemetry */
u32 xhci_controller_count(void);
u32 xhci_port_count(void);
u32 xhci_device_count(void);
u32 xhci_online_devices(void);
u32 xhci_hid_count(void);
u32 xhci_msc_count(void);
u64 xhci_io_count(void);
u64 xhci_error_count(void);
u64 xhci_hotplug_events(void);

typedef struct {
    u8  ctrl;
    u8  port;
    u8  slot;
    u8  speed;
    u8  kind;       /* 0 none, 1 mass storage, 2 HID keyboard, 3 HID mouse */
    u8  online;
    u16 vid;
    u16 pid;
    u32 sector_size;
    u64 sectors;
    u64 io_count;
    u64 errors;
    char dev_name[32];
} xhci_dev_info_t;

u32 xhci_dev_info_count(void);
bool xhci_dev_info_at(u32 index, xhci_dev_info_t *out);

#endif /* YAM_DRIVERS_XHCI_H */
