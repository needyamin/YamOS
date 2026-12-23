/* ============================================================================
 * YamKernel — PCI AHCI (Serial ATA) Host Controller Driver
 * ============================================================================
 * Phase 8 t4: AHCI HBA port / DMA command-list block I/O, port hotplug and
 * surprise-removal handling. Each attached SATA disk is exposed as a block
 * device ("ahci0", "ahci1", ...) registered with the block core.
 * ============================================================================ */
#ifndef YAM_DRIVERS_AHCI_H
#define YAM_DRIVERS_AHCI_H

#include <nexus/types.h>

/* Probe all AHCI controllers on the PCI bus and attach SATA disks. */
void ahci_init_all(void);

/* Poll implemented ports for attach / surprise-removal transitions. */
void ahci_hotplug_poll(void);

/* Telemetry */
u32 ahci_controller_count(void);
u32 ahci_port_count(void);      /* implemented ports across all HBAs */
u32 ahci_device_count(void);    /* currently attached SATA disks */
u32 ahci_online_ports(void);    /* ports with an active device */
u64 ahci_io_count(void);        /* completed READ/WRITE/FLUSH commands */
u64 ahci_error_count(void);
u64 ahci_hotplug_events(void);  /* attach + removal transitions */

/* Per-port snapshot (for the phase 8 gate probe) */
typedef struct {
    u8  ctrl;
    u8  port;
    u8  present;
    u8  online;
    u16 sig;
    u32 sector_size;
    u64 sectors;
    u64 io_count;
    u64 errors;
    char dev_name[32];
} ahci_port_info_t;

u32 ahci_port_info_count(void);
bool ahci_port_info_at(u32 index, ahci_port_info_t *out);

#endif /* YAM_DRIVERS_AHCI_H */
