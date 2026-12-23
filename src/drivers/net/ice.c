/* ============================================================================
 * YamKernel — Intel E810 (ice) 25/100GbE Server NIC — identify baseline
 *
 * Phase 10 t4 covers the 10/25/100GbE server NIC family.  The E810 (ice)
 * datapath uses a different descriptor/RX-queue architecture (32-byte flexible
 * descriptors, DDP) that needs validation on physical hardware; this baseline
 * performs PCI identify + BAR0 sizing + capability reporting so the HCL probe
 * can inventory E810 adapters without claiming a datapath that is not enabled.
 * ============================================================================ */
#include "ice.h"
#include "../../lib/kprintf.h"
#include "../bus/pci.h"

static const u16 g_ice_ids[] = {
    0x1592, /* E810-C (100GbE) */
    0x1593, /* E810-XXV (25GbE) */
    0x159B, /* E810-S */
    0x1889, /* E810 backplane */
};

static bool g_ice_seen;
static u16 g_ice_dev;
static u8 g_ice_bus, g_ice_slot, g_ice_func;

bool ice_is_ready(void) { return false; } /* datapath not enabled in baseline */
u16  ice_queue_pairs(void) { return 256; }
bool ice_probe_seen(void) { return g_ice_seen; }
u16  ice_probe_device(void) { return g_ice_dev; }

bool ice_init(void) {
    u32 n = pci_device_count();
    for (u32 i = 0; i < n; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d || d->vendor_id != 0x8086 || d->class_id != 0x02) continue;
        for (usize j = 0; j < sizeof(g_ice_ids) / sizeof(g_ice_ids[0]); j++) {
            if (d->device_id != g_ice_ids[j]) continue;
            g_ice_seen = true;
            g_ice_dev = d->device_id;
            g_ice_bus = (u8)d->bus;
            g_ice_slot = (u8)d->slot;
            g_ice_func = (u8)d->func;
            pci_bar_t bar0;
            u64 bar_sz = 0;
            if (pci_read_bar(d, 0, &bar0) && bar0.type != PCI_BAR_IO) bar_sz = bar0.size;
            kprintf("[ice] identified Intel %04x:%04x at %02x:%02x.%u bar0=0x%llx "
                    "max_queues=256 speed=%s (identify baseline)\n",
                    d->vendor_id, d->device_id, d->bus, d->slot, d->func,
                    (unsigned long long)bar_sz,
                    d->device_id == 0x1592 ? "100GbE" : "25GbE");
            return false; /* do not bind: datapath not implemented */
        }
    }
    return false;
}
