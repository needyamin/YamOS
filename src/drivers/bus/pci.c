/* ============================================================================
 * YamKernel — PCI Bus Enumeration Driver Implementation
 * ============================================================================ */

#include "pci.h"
#include "../../cpu/acpi.h"
#include "../../cpu/apic.h"
#include "../../mem/vmm.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"

/* ECAM virtual window per scanned bus (1 MiB = 32 slots * 8 funcs * 4 KiB) */
static volatile u8 *g_ecam_bus_virt[256];
static bool g_ecam_active = false;
static u64  g_ecam_phys_base = 0;

static volatile u8 *pci_ecam_bus_map(u8 bus) {
    if (!g_ecam_active) return NULL;
    if (g_ecam_bus_virt[bus]) return g_ecam_bus_virt[bus];
    const acpi_info_t *ac = acpi_get();
    if (!ac) return NULL;
    for (u32 i = 0; i < ac->mcfg_count; i++) {
        const acpi_mcfg_alloc_t *m = &ac->mcfg[i];
        if (m->segment_group != 0 || m->base_addr == 0) continue;
        if (bus >= m->start_bus && bus <= m->end_bus) {
            u64 bus_phys = m->base_addr + ((u64)bus << 20);
            volatile u8 *va = (volatile u8 *)vmm_iomap(bus_phys, 256u * 4096u);
            if (va) {
                g_ecam_bus_virt[bus] = va;
                return va;
            }
        }
    }
    return NULL;
}

static volatile u8 *pci_ecam_fn_ptr(u8 bus, u8 slot, u8 func, u16 offset) {
    if (slot >= 32 || func >= 8 || offset >= 4096) return NULL;
    volatile u8 *bus_va = pci_ecam_bus_map(bus);
    if (!bus_va) return NULL;
    return bus_va + ((u32)slot << 15) + ((u32)func << 12) + (offset & 0xFFCu);
}

bool pci_ecam_active(void) { return g_ecam_active; }
u64  pci_ecam_base(void)   { return g_ecam_phys_base; }

/* Port 0xCF8: CONFIG_ADDRESS
   Port 0xCFC: CONFIG_DATA */

u32 pci_read_ext_32(u8 bus, u8 slot, u8 func, u16 offset) {
    if (offset >= 4096) return 0xFFFFFFFFu;
    volatile u8 *ecam = pci_ecam_fn_ptr(bus, slot, func, offset);
    if (ecam) {
        return *(volatile const u32 *)ecam;
    }
    if (offset >= 0x100) return 0xFFFFFFFFu;
    u32 address = (u32)((1U << 31) | ((u32)bus << 16) | ((u32)slot << 11) | ((u32)func << 8) | (offset & 0xFCu));
    __asm__ volatile ("outl %0, %1" : : "a"(address), "d"(0xCF8));
    u32 ret;
    __asm__ volatile ("inl %1, %0" : "=a"(ret) : "d"(0xCFC));
    return ret;
}

u16 pci_read_ext_16(u8 bus, u8 slot, u8 func, u16 offset) {
    u32 dword = pci_read_ext_32(bus, slot, func, offset);
    return (u16)((dword >> ((offset & 2u) * 8u)) & 0xFFFFu);
}

u8 pci_read_ext_8(u8 bus, u8 slot, u8 func, u16 offset) {
    u32 dword = pci_read_ext_32(bus, slot, func, offset);
    return (u8)((dword >> ((offset & 3u) * 8u)) & 0xFFu);
}

void pci_write_ext_32(u8 bus, u8 slot, u8 func, u16 offset, u32 value) {
    if (offset >= 4096) return;
    volatile u8 *ecam = pci_ecam_fn_ptr(bus, slot, func, offset);
    if (ecam) {
        *(volatile u32 *)ecam = value;
        return;
    }
    if (offset >= 0x100) return;
    u32 address = (u32)((1U << 31) | ((u32)bus << 16) | ((u32)slot << 11) | ((u32)func << 8) | (offset & 0xFCu));
    __asm__ volatile ("outl %0, %1" : : "a"(address), "d"(0xCF8));
    __asm__ volatile ("outl %0, %1" : : "a"(value), "d"(0xCFC));
}

void pci_write_ext_16(u8 bus, u8 slot, u8 func, u16 offset, u16 value) {
    if (offset >= 4096) return;
    volatile u8 *ecam = pci_ecam_fn_ptr(bus, slot, func, offset);
    if (ecam) {
        *(volatile u16 *)(ecam + (offset & 2u)) = value;
        return;
    }
    if (offset >= 0x100) return;
    u32 address = (u32)((1U << 31) | ((u32)bus << 16) | ((u32)slot << 11) | ((u32)func << 8) | (offset & 0xFCu));
    u16 data_port = (u16)(0xCFCu + (offset & 2u));
    __asm__ volatile ("outl %0, %1" : : "a"(address), "d"(0xCF8));
    __asm__ volatile ("outw %0, %1" : : "a"(value), "d"(data_port));
}

void pci_write_ext_8(u8 bus, u8 slot, u8 func, u16 offset, u8 value) {
    if (offset >= 4096) return;
    volatile u8 *ecam = pci_ecam_fn_ptr(bus, slot, func, offset);
    if (ecam) {
        *(volatile u8 *)(ecam + (offset & 3u)) = value;
        return;
    }
    if (offset >= 0x100) return;
    u32 address = (u32)((1U << 31) | ((u32)bus << 16) | ((u32)slot << 11) | ((u32)func << 8) | (offset & 0xFCu));
    u16 data_port = (u16)(0xCFCu + (offset & 3u));
    __asm__ volatile ("outl %0, %1" : : "a"(address), "d"(0xCF8));
    __asm__ volatile ("outb %0, %1" : : "a"(value), "d"(data_port));
}

/* Legacy 0..255 helpers delegate to ECAM-aware accessors */
u32 pci_read_32(u8 bus, u8 slot, u8 func, u8 offset) {
    return pci_read_ext_32(bus, slot, func, (u16)offset);
}

u16 pci_read_16(u8 bus, u8 slot, u8 func, u8 offset) {
    return pci_read_ext_16(bus, slot, func, (u16)offset);
}

u8 pci_read_8(u8 bus, u8 slot, u8 func, u8 offset) {
    return pci_read_ext_8(bus, slot, func, (u16)offset);
}

void pci_write_32(u8 bus, u8 slot, u8 func, u8 offset, u32 value) {
    pci_write_ext_32(bus, slot, func, (u16)offset, value);
}

void pci_write_16(u8 bus, u8 slot, u8 func, u8 offset, u16 value) {
    pci_write_ext_16(bus, slot, func, (u16)offset, value);
}

void pci_write_8(u8 bus, u8 slot, u8 func, u8 offset, u8 value) {
    pci_write_ext_8(bus, slot, func, (u16)offset, value);
}

u16 pci_command(pci_device_t *dev) {
    if (!dev) return 0;
    return pci_read_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x04);
}

u16 pci_status(pci_device_t *dev) {
    if (!dev) return 0;
    return pci_read_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x06);
}

void pci_set_command_bits(pci_device_t *dev, u16 bits) {
    if (!dev) return;
    u16 cmd = pci_command(dev);
    cmd |= bits;
    pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x04, cmd);
    dev->command = cmd;
}

void pci_clear_command_bits(pci_device_t *dev, u16 bits) {
    if (!dev) return;
    u16 cmd = pci_command(dev);
    cmd &= (u16)~bits;
    pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x04, cmd);
    dev->command = cmd;
}

void pci_enable_io(pci_device_t *dev) {
    pci_set_command_bits(dev, 1u << 0);
}

void pci_enable_mmio(pci_device_t *dev) {
    pci_set_command_bits(dev, 1u << 1);
}

void pci_enable_bus_master(pci_device_t *dev) {
    pci_set_command_bits(dev, 1u << 2);
}

void pci_disable_legacy_interrupt(pci_device_t *dev) {
    pci_set_command_bits(dev, 1u << 10);
}

void pci_enable_legacy_interrupt(pci_device_t *dev) {
    pci_clear_command_bits(dev, 1u << 10);
}

u8 pci_find_capability(pci_device_t *dev, u8 cap_id) {
    if (!dev || !dev->has_capabilities) return 0;

    u8 ptr = dev->cap_ptr & 0xFC;
    for (u32 guard = 0; ptr >= 0x40 && guard < 48; guard++) {
        u8 id = pci_read_8((u8)dev->bus, (u8)dev->slot, (u8)dev->func, ptr);
        u8 next = pci_read_8((u8)dev->bus, (u8)dev->slot, (u8)dev->func, ptr + 1);
        if (id == cap_id) return ptr;
        ptr = next & 0xFC;
    }
    return 0;
}

bool pci_has_msi(pci_device_t *dev) {
    return dev && dev->has_msi;
}

bool pci_has_msix(pci_device_t *dev) {
    return dev && dev->has_msix;
}

u16 pci_find_ext_capability(pci_device_t *dev, u16 cap_id) {
    if (!dev || !dev->has_ecam) return 0;
    u16 pos = 0x100;
    for (u32 guard = 0; pos >= 0x100 && pos < 0x1000 && guard < 64; guard++) {
        u32 hdr = pci_read_ext_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, pos);
        if (hdr == 0 || hdr == 0xFFFFFFFFu) break;
        u16 id = (u16)(hdr & 0xFFFFu);
        if (id == cap_id) return pos;
        u16 next = (u16)((hdr >> 20) & 0xFFCu);
        if (next == 0 || next == pos) break;
        pos = next;
    }
    return 0;
}

u16 pci_msix_table_size(pci_device_t *dev) {
    if (!dev || !dev->has_msix) return 0;
    u16 ctl = pci_read_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msix_cap + 2));
    return (u16)((ctl & 0x07FFu) + 1u);
}

bool pci_enable_msix(pci_device_t *dev, u16 count, const u8 *vectors, const u32 *lapic_ids) {
    if (!dev || !dev->has_msix || !vectors || count == 0) return false;
    u16 tbl_size = pci_msix_table_size(dev);
    if (count > tbl_size) count = tbl_size;

    u32 table_info = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msix_cap + 4));
    u8 bar_idx = (u8)(table_info & 0x7u);
    u32 table_off = table_info & ~0x7u;

    pci_bar_t bar;
    if (!pci_read_bar(dev, bar_idx, &bar) || bar.type == PCI_BAR_IO || !bar.base) {
        return false;
    }

    pci_enable_mmio(dev);
    pci_enable_bus_master(dev);
    pci_disable_legacy_interrupt(dev);

    /* Mask whole function while programming MSI-X table entries */
    u16 ctl = pci_read_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msix_cap + 2));
    ctl |= (1u << 15) | (1u << 14); /* Enable | Function Mask */
    pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msix_cap + 2), ctl);

    usize map_len = (usize)tbl_size * 16u;
    if (map_len < 4096) map_len = 4096;
    volatile u32 *tbl = (volatile u32 *)vmm_iomap(bar.base + table_off, map_len);
    if (!tbl) {
        ctl &= (u16)~((1u << 15) | (1u << 14));
        pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msix_cap + 2), ctl);
        return false;
    }

    for (u16 i = 0; i < tbl_size; i++) {
        volatile u32 *entry = tbl + ((usize)i * 4u);
        if (i < count) {
            u32 dest = lapic_ids ? lapic_ids[i] : 0u;
            u64 maddr = apic_msi_address(dest);
            u32 mdata = apic_msi_data(vectors[i]);
            entry[0] = (u32)(maddr & 0xFFFFFFFFu);
            entry[1] = (u32)(maddr >> 32);
            entry[2] = mdata;
            entry[3] = 0u; /* Unmask entry */
        } else {
            entry[3] = 1u; /* Mask unused entry */
        }
    }

    /* Clear Function Mask while keeping MSI-X Enabled */
    ctl &= (u16)~(1u << 14);
    ctl |= (1u << 15);
    pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msix_cap + 2), ctl);
    return true;
}

bool pci_enable_msi(pci_device_t *dev, u8 vector, u32 lapic_id) {
    if (!dev || !dev->has_msi) return false;
    pci_enable_bus_master(dev);
    pci_disable_legacy_interrupt(dev);

    u16 ctl = pci_read_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msi_cap + 2));
    bool is_64 = (ctl & (1u << 7)) != 0;
    u64 maddr = apic_msi_address(lapic_id);
    u32 mdata = apic_msi_data(vector);

    pci_write_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msi_cap + 4),
                 (u32)(maddr & 0xFFFFFFFFu));
    if (is_64) {
        pci_write_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msi_cap + 8),
                     (u32)(maddr >> 32));
        pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msi_cap + 12),
                     (u16)mdata);
    } else {
        pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msi_cap + 8),
                     (u16)mdata);
    }

    ctl &= (u16)~(0x7u << 4); /* 1 vector requested (2^0) */
    ctl |= 1u;                /* MSI Enable */
    pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(dev->msi_cap + 2), ctl);
    return true;
}

static u64 pci_bar_size_mask(pci_bar_type_t type) {
    return type == PCI_BAR_IO ? ~0x3ULL : ~0xFULL;
}

bool pci_read_bar(pci_device_t *dev, u8 bar_index, pci_bar_t *out) {
    if (!dev || !out || bar_index >= 6) return false;
    memset(out, 0, sizeof(*out));

    u8 off = (u8)(0x10 + bar_index * 4);
    u32 raw = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off);
    if (raw == 0 || raw == 0xFFFFFFFF) return false;

    out->index = bar_index;
    if (raw & 1) {
        out->type = PCI_BAR_IO;
        out->base = raw & ~0x3ULL;
    } else {
        u32 mem_type = (raw >> 1) & 0x3;
        out->prefetchable = (raw & 0x8) != 0;
        if (mem_type == 0x2 && bar_index < 5) {
            u32 raw_hi = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off + 4);
            out->type = PCI_BAR_MMIO64;
            out->base = ((u64)raw_hi << 32) | (raw & ~0xFULL);
        } else {
            out->type = PCI_BAR_MMIO32;
            out->base = raw & ~0xFULL;
        }
    }

    u16 command = pci_command(dev);
    pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x04,
                 command & (u16)~0x0003);

    if (out->type == PCI_BAR_MMIO64 && bar_index < 5) {
        u32 raw_hi = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off + 4);
        pci_write_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off, 0xFFFFFFFF);
        pci_write_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off + 4, 0xFFFFFFFF);
        u32 size_raw = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off);
        u32 size_hi = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off + 4);
        u64 mask = ((u64)size_hi << 32) | (size_raw & pci_bar_size_mask(out->type));
        out->size = mask ? (~mask + 1) : 0;
        pci_write_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off + 4, raw_hi);
    } else {
        pci_write_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off, 0xFFFFFFFF);
        u32 size_raw = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off);
        u32 mask = size_raw & (u32)pci_bar_size_mask(out->type);
        out->size = mask ? (~(u64)mask + 1) & 0xFFFFFFFFULL : 0;
    }
    pci_write_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, off, raw);

    pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x04, command);
    dev->command = command;

    return out->base != 0;
}

const char* pci_class_name(u8 class_id) {
    switch (class_id) {
        case 0x00: return "Unclassified";
        case 0x01: return "Mass Storage Controller";
        case 0x02: return "Network Controller";
        case 0x03: return "Display Controller";
        case 0x04: return "Multimedia Controller";
        case 0x05: return "Memory Controller";
        case 0x06: return "Bridge Device";
        case 0x07: return "Simple Communication";
        case 0x08: return "Base System Peripheral";
        case 0x09: return "Input Device Controller";
        case 0x0A: return "Docking Station";
        case 0x0B: return "Processor";
        case 0x0C: return "Serial Bus Controller";
        case 0x0D: return "Wireless Controller";
        default:   return "Unknown";
    }
}

/* Storage for devices found */
#define MAX_PCI_DEVICES 128
static pci_device_t pci_devices[MAX_PCI_DEVICES];
static u32 pci_dev_count = 0;
static bool pci_bus_scanned[256];

static void pci_scan_bus(u8 bus);

static bool pci_is_bridge(const pci_device_t *dev) {
    return dev && dev->class_id == 0x06 && dev->subclass_id == 0x04;
}

static void pci_fill_capabilities(pci_device_t *dev) {
    dev->status = pci_status(dev);
    dev->has_capabilities = (dev->status & (1u << 4)) != 0;
    if (!dev->has_capabilities) return;

    u8 header = dev->header_type & 0x7F;
    if (header != 0x00 && header != 0x01) return;

    dev->cap_ptr = pci_read_8((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x34) & 0xFC;
    dev->msi_cap = pci_find_capability(dev, 0x05);
    dev->msix_cap = pci_find_capability(dev, 0x11);
    dev->has_msi = dev->msi_cap != 0;
    dev->has_msix = dev->msix_cap != 0;

    dev->has_ecam = (pci_ecam_fn_ptr((u8)dev->bus, (u8)dev->slot, (u8)dev->func, 0x100) != NULL);
    dev->pcie_ext_cap_count = 0;
    if (dev->has_ecam) {
        u16 pos = 0x100;
        for (u32 guard = 0; pos >= 0x100 && pos < 0x1000 && guard < 64; guard++) {
            u32 hdr = pci_read_ext_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, pos);
            if (hdr == 0 || hdr == 0xFFFFFFFFu) break;
            dev->pcie_ext_cap_count++;
            u16 next = (u16)((hdr >> 20) & 0xFFCu);
            if (next == 0 || next == pos) break;
            pos = next;
        }
    }
}

static void check_function(u8 bus, u8 slot, u8 func) {
    u16 vendor = pci_read_16(bus, slot, func, 0);
    if (vendor == 0xFFFF) return; /* Device doesn't exist */

    if (pci_dev_count >= MAX_PCI_DEVICES) return;

    pci_device_t *dev = &pci_devices[pci_dev_count++];
    memset(dev, 0, sizeof(*dev));
    dev->bus = bus;
    dev->slot = slot;
    dev->func = func;
    dev->vendor_id = vendor;
    dev->device_id = pci_read_16(bus, slot, func, 2);
    dev->revision_id = pci_read_8(bus, slot, func, 8);
    dev->class_id = pci_read_8(bus, slot, func, 11);
    dev->subclass_id = pci_read_8(bus, slot, func, 10);
    dev->prog_if = pci_read_8(bus, slot, func, 9);
    dev->header_type = pci_read_8(bus, slot, func, 14);
    dev->command = pci_command(dev);
    dev->status = pci_status(dev);
    dev->interrupt_line = pci_read_8(bus, slot, func, 0x3C);
    dev->interrupt_pin = pci_read_8(bus, slot, func, 0x3D);
    dev->secondary_bus = pci_is_bridge(dev) ? pci_read_8(bus, slot, func, 0x19) : 0;
    pci_fill_capabilities(dev);

    if (pci_is_bridge(dev) && dev->secondary_bus != 0 && dev->secondary_bus != bus) {
        pci_scan_bus(dev->secondary_bus);
    }
}

static void pci_scan_slot(u8 bus, u8 slot) {
    u16 vendor = pci_read_16(bus, slot, 0, 0);
    if (vendor == 0xFFFF) return;

    check_function(bus, slot, 0);

    u8 header_type = pci_read_8(bus, slot, 0, 14);
    if ((header_type & 0x80) != 0) {
        for (u8 func = 1; func < 8; func++) {
            check_function(bus, slot, func);
        }
    }
}

static void pci_scan_bus(u8 bus) {
    if (pci_bus_scanned[bus]) return;
    pci_bus_scanned[bus] = true;

    for (u8 slot = 0; slot < 32; slot++) {
        pci_scan_slot(bus, slot);
    }
}

void pci_init(void) {
    pci_dev_count = 0;
    memset(pci_bus_scanned, 0, sizeof(pci_bus_scanned));
    memset((void *)g_ecam_bus_virt, 0, sizeof(g_ecam_bus_virt));
    g_ecam_active = false;
    g_ecam_phys_base = 0;

    const acpi_info_t *ac = acpi_get();
    if (ac && ac->mcfg_count > 0 && ac->mcfg[0].base_addr != 0) {
        g_ecam_active = true;
        g_ecam_phys_base = ac->mcfg[0].base_addr;
    }

    u8 header_type = pci_read_8(0, 0, 0, 14);
    if ((header_type & 0x80) == 0) {
        pci_scan_bus(0);
    } else {
        for (u8 func = 0; func < 8; func++) {
            if (pci_read_16(0, 0, func, 0) != 0xFFFF) {
                pci_scan_bus(func);
            }
        }
    }

    u32 bus_count = 0;
    for (u32 i = 0; i < 256; i++) {
        if (pci_bus_scanned[i]) bus_count++;
    }
    kprintf_color(0xFF00FF88, "[PCI] Bridge-aware scan: %u bus(es), %u device(s) (ECAM=%s base=0x%lx).\n",
                  bus_count, pci_dev_count,
                  g_ecam_active ? "yes" : "cf8-fallback", g_ecam_phys_base);
}

pci_device_t* pci_get_device(u16 vendor_id, u16 device_id) {
    for (u32 i = 0; i < pci_dev_count; i++) {
        if (pci_devices[i].vendor_id == vendor_id && pci_devices[i].device_id == device_id) {
            return &pci_devices[i];
        }
    }
    return NULL;
}

u32 pci_device_count(void) {
    return pci_dev_count;
}

pci_device_t *pci_device_at(u32 index) {
    if (index >= pci_dev_count) return NULL;
    return &pci_devices[index];
}

/* ---- SR-IOV VF Provisioning (PCIe Extended Cap 0x0010) ---- */
#define PCIE_EXT_CAP_SRIOV    0x0010u
#define SRIOV_REG_CTRL        0x08u
#define SRIOV_REG_INIT_VFS    0x0Cu
#define SRIOV_REG_TOTAL_VFS   0x0Eu
#define SRIOV_REG_NUM_VFS     0x10u
#define SRIOV_REG_VF_OFFSET   0x14u
#define SRIOV_REG_VF_STRIDE   0x16u
#define SRIOV_REG_VF_DEV_ID   0x1Au
#define SRIOV_CTRL_VFE        (1u << 0)
#define SRIOV_CTRL_MSE        (1u << 3)
#define SRIOV_CTRL_ARI        (1u << 4)

bool pci_sriov_query(pci_device_t *dev, pci_sriov_info_t *out) {
    if (!dev || !out || !dev->has_ecam) return false;
    u16 cap = pci_find_ext_capability(dev, PCIE_EXT_CAP_SRIOV);
    if (!cap) return false;
    memset(out, 0, sizeof(*out));
    out->cap_off      = cap;
    u16 ctrl          = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u16)(cap + SRIOV_REG_CTRL));
    out->initial_vfs  = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u16)(cap + SRIOV_REG_INIT_VFS));
    out->total_vfs    = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u16)(cap + SRIOV_REG_TOTAL_VFS));
    out->num_vfs      = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u16)(cap + SRIOV_REG_NUM_VFS));
    out->vf_offset    = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u16)(cap + SRIOV_REG_VF_OFFSET));
    out->vf_stride    = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u16)(cap + SRIOV_REG_VF_STRIDE));
    out->vf_device_id = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u16)(cap + SRIOV_REG_VF_DEV_ID));
    out->enabled      = (ctrl & SRIOV_CTRL_VFE) != 0;
    return out->total_vfs > 0;
}

int pci_sriov_enable(pci_device_t *dev, u16 num_vfs) {
    pci_sriov_info_t info;
    if (!pci_sriov_query(dev, &info)) return -1;
    if (num_vfs == 0 || num_vfs > info.total_vfs) return -1;
    pci_write_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                     (u16)(info.cap_off + SRIOV_REG_NUM_VFS), num_vfs);
    u16 ctrl = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                               (u16)(info.cap_off + SRIOV_REG_CTRL));
    ctrl |= SRIOV_CTRL_VFE | SRIOV_CTRL_MSE | SRIOV_CTRL_ARI;
    pci_write_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                     (u16)(info.cap_off + SRIOV_REG_CTRL), ctrl);
    kprintf("[SRIOV] enabled %u/%u VFs on %02x:%02x.%u (vf_dev=0x%04x)\n",
            (unsigned)num_vfs, (unsigned)info.total_vfs,
            dev->bus, dev->slot, dev->func, (unsigned)info.vf_device_id);
    return 0;
}

int pci_sriov_disable(pci_device_t *dev) {
    pci_sriov_info_t info;
    if (!pci_sriov_query(dev, &info)) return -1;
    u16 ctrl = pci_read_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                               (u16)(info.cap_off + SRIOV_REG_CTRL));
    ctrl &= ~(u16)SRIOV_CTRL_VFE;
    pci_write_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                     (u16)(info.cap_off + SRIOV_REG_CTRL), ctrl);
    pci_write_ext_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                     (u16)(info.cap_off + SRIOV_REG_NUM_VFS), 0u);
    return 0;
}

void pci_dump(void) {
    for (u32 i = 0; i < pci_dev_count; i++) {
        pci_device_t *d = &pci_devices[i];
        kprintf_color(0xFF00FF88, "  ║   ");
        kprintf_color(0xFF00FF88, "●");
        kprintf_color(0xFF00DDFF, " %02x:%02x.%x ", d->bus, d->slot, d->func);
        kprintf_color(0xFF666666, "[");
        kprintf_color(0xFFFFDD00, "%04x:%04x", d->vendor_id, d->device_id);
        kprintf_color(0xFF666666, "] ");
        kprintf_color(0xFFCCCCCC, "%s", pci_class_name(d->class_id));
        if (d->has_msi || d->has_msix) {
            kprintf_color(0xFF888888, " caps:%s%s",
                          d->has_msi ? " msi" : "",
                          d->has_msix ? " msix" : "");
        }
        if (pci_is_bridge(d)) {
            kprintf_color(0xFF888888, " secbus=%u", d->secondary_bus);
        }
        kprintf("\n");
    }
    if (pci_dev_count == 0) {
        kprintf_color(0xFF00FF88, "  ║   ");
        kprintf_color(0xFF666666, "(no devices found)\n");
    }
}
