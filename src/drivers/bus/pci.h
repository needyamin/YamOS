/* ============================================================================
 * YamKernel — PCI Bus Enumeration Driver
 * ============================================================================ */

#ifndef _DRIVERS_PCI_H
#define _DRIVERS_PCI_H

#include <nexus/types.h>

/* PCI Device structure */
typedef struct {
    u16 bus;
    u16 slot;
    u16 func;
    u16 vendor_id;
    u16 device_id;
    u8  class_id;
    u8  subclass_id;
    u8  prog_if;
    u8  header_type;
    u8  revision_id;
    u8  interrupt_line;
    u8  interrupt_pin;
    u8  secondary_bus;
    u16 command;
    u16 status;
    u8  cap_ptr;
    u8  msi_cap;
    u8  msix_cap;
    u16 pcie_ext_cap_count;
    bool has_capabilities;
    bool has_msi;
    bool has_msix;
    bool has_ecam;
} pci_device_t;

typedef enum {
    PCI_BAR_NONE = 0,
    PCI_BAR_IO,
    PCI_BAR_MMIO32,
    PCI_BAR_MMIO64,
} pci_bar_type_t;

typedef struct {
    pci_bar_type_t type;
    u8  index;
    u64 base;
    u64 size;
    bool prefetchable;
} pci_bar_t;

/* Initialize PCI subsystem (scans and populates graph nodes) */
void pci_init(void);

/* Dump all detected PCI devices to the screen */
void pci_dump(void);

/* Inventory access for driver core */
u32 pci_device_count(void);
pci_device_t *pci_device_at(u32 index);
const char *pci_class_name(u8 class_id);

/* Get a specific device by Vendor and Device ID */
pci_device_t* pci_get_device(u16 vendor_id, u16 device_id);

/* Raw PCI configuration space access */
u32 pci_read_32(u8 bus, u8 slot, u8 func, u8 offset);
u16 pci_read_16(u8 bus, u8 slot, u8 func, u8 offset);
u8  pci_read_8(u8 bus, u8 slot, u8 func, u8 offset);
void pci_write_32(u8 bus, u8 slot, u8 func, u8 offset, u32 value);
void pci_write_16(u8 bus, u8 slot, u8 func, u8 offset, u16 value);
void pci_write_8(u8 bus, u8 slot, u8 func, u8 offset, u8 value);

/* Extended PCIe configuration space access (0..4095 via ECAM when available) */
bool pci_ecam_active(void);
u64  pci_ecam_base(void);
u32  pci_read_ext_32(u8 bus, u8 slot, u8 func, u16 offset);
u16  pci_read_ext_16(u8 bus, u8 slot, u8 func, u16 offset);
u8   pci_read_ext_8(u8 bus, u8 slot, u8 func, u16 offset);
void pci_write_ext_32(u8 bus, u8 slot, u8 func, u16 offset, u32 value);
void pci_write_ext_16(u8 bus, u8 slot, u8 func, u16 offset, u16 value);
void pci_write_ext_8(u8 bus, u8 slot, u8 func, u16 offset, u8 value);
u16  pci_find_ext_capability(pci_device_t *dev, u16 cap_id);

/* Device enablement helpers used by real drivers */
u16 pci_command(pci_device_t *dev);
u16 pci_status(pci_device_t *dev);
void pci_set_command_bits(pci_device_t *dev, u16 bits);
void pci_clear_command_bits(pci_device_t *dev, u16 bits);
void pci_enable_io(pci_device_t *dev);
void pci_enable_mmio(pci_device_t *dev);
void pci_enable_bus_master(pci_device_t *dev);
void pci_disable_legacy_interrupt(pci_device_t *dev);
void pci_enable_legacy_interrupt(pci_device_t *dev);

/* PCI capability list & MSI/MSI-X helpers. Returns 0 when absent. */
u8   pci_find_capability(pci_device_t *dev, u8 cap_id);
bool pci_has_msi(pci_device_t *dev);
bool pci_has_msix(pci_device_t *dev);
u16  pci_msix_table_size(pci_device_t *dev);
bool pci_enable_msix(pci_device_t *dev, u16 count, const u8 *vectors, const u32 *lapic_ids);
bool pci_enable_msi(pci_device_t *dev, u8 vector, u32 lapic_id);

/* SR-IOV (PCIe Extended Capability 0x0010) */
typedef struct {
    u16 cap_off;
    u16 total_vfs;
    u16 initial_vfs;
    u16 num_vfs;
    u16 vf_offset;
    u16 vf_stride;
    u16 vf_device_id;
    bool enabled;
} pci_sriov_info_t;

bool pci_sriov_query(pci_device_t *dev, pci_sriov_info_t *out);
int  pci_sriov_enable(pci_device_t *dev, u16 num_vfs);
int  pci_sriov_disable(pci_device_t *dev);

/* BAR decoder. Returns false when the BAR is absent or invalid. */
bool pci_read_bar(pci_device_t *dev, u8 bar_index, pci_bar_t *out);

#endif /* _DRIVERS_PCI_H */
