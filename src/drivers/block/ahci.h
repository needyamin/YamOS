/* ============================================================================
 * YamKernel — PCI AHCI (Serial ATA) Host Controller Driver
 * 32-deep NCQ (FPDMA QUEUED), ATA SMART health polling, and hotplug support.
 * ============================================================================ */
#ifndef YAM_DRIVERS_AHCI_H
#define YAM_DRIVERS_AHCI_H

#include <nexus/types.h>

typedef struct {
    u8  valid;
    u8  health_ok;
    i16 temp_c;
    u32 reallocated_sectors;
    u64 power_on_hours;
} ahci_smart_t;

void ahci_init_all(void);
void ahci_hotplug_poll(void);

u32 ahci_controller_count(void);
u32 ahci_port_count(void);
u32 ahci_device_count(void);
u32 ahci_online_ports(void);
u64 ahci_io_count(void);
u64 ahci_error_count(void);
u64 ahci_hotplug_events(void);

typedef struct {
    u8  ctrl;
    u8  port;
    u8  present;
    u8  online;
    u8  ncq_enabled;
    u8  ncq_depth;
    u16 sig;
    u32 sector_size;
    u64 sectors;
    u64 io_count;
    u64 errors;
    char dev_name[32];
} ahci_port_info_t;

u32  ahci_port_info_count(void);
bool ahci_port_info_at(u32 index, ahci_port_info_t *out);
bool ahci_get_smart(u32 index, ahci_smart_t *out);

#endif /* YAM_DRIVERS_AHCI_H */
