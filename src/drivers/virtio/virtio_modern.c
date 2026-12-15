/* ============================================================================
 * YamKernel — Modern VirtIO 1.2 PCI Transport Implementation
 * ============================================================================ */
#include "virtio_modern.h"
#include "../../cpu/apic.h"
#include "../../cpu/idt.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"

/* virtio_pci_common_cfg offsets (VirtIO spec v1.2 §4.1.4.3) */
#define VCFG_DEV_FEAT_SEL   0x00
#define VCFG_DEV_FEAT       0x04
#define VCFG_DRV_FEAT_SEL   0x08
#define VCFG_DRV_FEAT       0x0C
#define VCFG_MSIX_CONFIG    0x10
#define VCFG_NUM_QUEUES     0x12
#define VCFG_DEV_STATUS     0x14
#define VCFG_CFG_GEN        0x15
#define VCFG_Q_SELECT       0x16
#define VCFG_Q_SIZE         0x18
#define VCFG_Q_MSIX_VEC     0x1A
#define VCFG_Q_ENABLE       0x1C
#define VCFG_Q_NOTIFY_OFF   0x1E
#define VCFG_Q_DESC_LO      0x20
#define VCFG_Q_DESC_HI      0x24
#define VCFG_Q_DRV_LO       0x28
#define VCFG_Q_DRV_HI       0x2C
#define VCFG_Q_DEV_LO       0x30
#define VCFG_Q_DEV_HI       0x34

static inline u8 mmio_r8(volatile u8 *p) { return *p; }
static inline u16 mmio_r16(volatile u8 *p) { return *(volatile u16 *)p; }
static inline u32 mmio_r32(volatile u8 *p) { return *(volatile u32 *)p; }
static inline void mmio_w8(volatile u8 *p, u8 v) { *p = v; }
static inline void mmio_w16(volatile u8 *p, u16 v) { *(volatile u16 *)p = v; }
static inline void mmio_w32(volatile u8 *p, u32 v) { *(volatile u32 *)p = v; }

static inline void mmio_w64_split(volatile u8 *p, u64 v) {
    mmio_w32(p, (u32)(v & 0xFFFFFFFFu));
    mmio_w32(p + 4, (u32)(v >> 32));
}

static volatile u8 *virtio_map_bar_cached(virtio_modern_dev_t *m, u8 bar_idx) {
    if (!m || bar_idx >= 6) return NULL;
    if (m->bar_va[bar_idx]) return m->bar_va[bar_idx];
    pci_bar_t bar;
    if (!pci_read_bar(m->pci, bar_idx, &bar) || bar.type == PCI_BAR_IO || !bar.base) {
        return NULL;
    }
    usize len = bar.size ? (usize)bar.size : PAGE_SIZE;
    if (len < PAGE_SIZE) len = PAGE_SIZE;
    volatile u8 *va = (volatile u8 *)vmm_iomap(bar.base, len);
    if (!va) return NULL;
    m->bar_va[bar_idx] = va;
    m->bar_size[bar_idx] = len;
    return va;
}

bool virtio_modern_probe(pci_device_t *pci, virtio_modern_dev_t *out) {
    if (!pci || !out || !pci->has_capabilities) return false;
    memset(out, 0, sizeof(*out));
    out->pci = pci;

    u8 ptr = pci->cap_ptr & 0xFCu;
    for (u32 guard = 0; ptr >= 0x40 && guard < 48; guard++) {
        u8 id = pci_read_8((u8)pci->bus, (u8)pci->slot, (u8)pci->func, ptr);
        u8 next = pci_read_8((u8)pci->bus, (u8)pci->slot, (u8)pci->func, (u8)(ptr + 1));
        if (id == VIRTIO_PCI_CAP_ID) {
            u8 cfg_type = pci_read_8((u8)pci->bus, (u8)pci->slot, (u8)pci->func, (u8)(ptr + 3));
            u8 bar_idx  = pci_read_8((u8)pci->bus, (u8)pci->slot, (u8)pci->func, (u8)(ptr + 4));
            u32 offset  = pci_read_32((u8)pci->bus, (u8)pci->slot, (u8)pci->func, (u8)(ptr + 8));
            u32 length  = pci_read_32((u8)pci->bus, (u8)pci->slot, (u8)pci->func, (u8)(ptr + 12));
            if (cfg_type == VIRTIO_PCI_CAP_COMMON_CFG ||
                cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG ||
                cfg_type == VIRTIO_PCI_CAP_ISR_CFG ||
                cfg_type == VIRTIO_PCI_CAP_DEVICE_CFG) {
                volatile u8 *bar_base = virtio_map_bar_cached(out, bar_idx);
                if (bar_base && (u64)offset < out->bar_size[bar_idx]) {
                    volatile u8 *region = bar_base + offset;
                    if (cfg_type == VIRTIO_PCI_CAP_COMMON_CFG && !out->common_cfg) {
                        out->common_cfg = region;
                    } else if (cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG && !out->notify_cfg) {
                        out->notify_cfg = region;
                        out->notify_off_multiplier = pci_read_32((u8)pci->bus, (u8)pci->slot,
                                                                 (u8)pci->func, (u8)(ptr + 16));
                    } else if (cfg_type == VIRTIO_PCI_CAP_ISR_CFG && !out->isr_cfg) {
                        out->isr_cfg = region;
                    } else if (cfg_type == VIRTIO_PCI_CAP_DEVICE_CFG && !out->device_cfg) {
                        out->device_cfg = region;
                        out->device_cfg_len = length;
                    }
                }
            }
        }
        ptr = next & 0xFCu;
    }

    return out->common_cfg != NULL && out->notify_cfg != NULL;
}

void virtio_modern_set_status(virtio_modern_dev_t *m, u8 status) {
    if (!m || !m->common_cfg) return;
    mmio_w8(m->common_cfg + VCFG_DEV_STATUS, status);
    (void)mmio_r8(m->common_cfg + VCFG_DEV_STATUS);
}

u8 virtio_modern_get_status(virtio_modern_dev_t *m) {
    if (!m || !m->common_cfg) return 0;
    return mmio_r8(m->common_cfg + VCFG_DEV_STATUS);
}

void virtio_modern_driver_ok(virtio_modern_dev_t *m) {
    u8 s = virtio_modern_get_status(m);
    virtio_modern_set_status(m, (u8)(s | VIRTIO_STATUS_DRIVER_OK));
}

#define VIRTIO_MAX_MSIX_SLOTS 64
typedef struct {
    u8 vector;
    virtio_modern_dev_t *dev;
    void (*cb)(u8 vec);
} virtio_msix_slot_t;

static virtio_msix_slot_t g_vmsix[VIRTIO_MAX_MSIX_SLOTS];

static void virtio_msix_dispatch(interrupt_frame_t *f) {
    u8 vec = (u8)f->int_no;
    for (u32 i = 0; i < VIRTIO_MAX_MSIX_SLOTS; i++) {
        if (g_vmsix[i].dev && g_vmsix[i].vector == vec) {
            __atomic_fetch_add(&g_vmsix[i].dev->irq_count, 1u, __ATOMIC_RELAXED);
            if (g_vmsix[i].cb) g_vmsix[i].cb(vec);
            break;
        }
    }
}

bool virtio_modern_setup_msix(virtio_modern_dev_t *m, u16 vector_count, void (*handler)(u8 vec)) {
    if (!m || !m->pci || !pci_has_msix(m->pci)) return false;
    u16 tbl = pci_msix_table_size(m->pci);
    if (vector_count == 0) vector_count = 1;
    if (vector_count > 16) vector_count = 16;
    if (vector_count > tbl) vector_count = tbl;

    u32 dests[16];
    for (u16 i = 0; i < vector_count; i++) {
        u8 vec = apic_alloc_msi_vector();
        m->msix_idt_vecs[i] = vec;
        dests[i] = 0u; /* BSP LAPIC by default */
        for (u32 s = 0; s < VIRTIO_MAX_MSIX_SLOTS; s++) {
            if (!g_vmsix[s].dev) {
                g_vmsix[s].vector = vec;
                g_vmsix[s].dev = m;
                g_vmsix[s].cb = handler;
                break;
            }
        }
        idt_register_handler(vec, virtio_msix_dispatch);
    }

    if (!pci_enable_msix(m->pci, vector_count, m->msix_idt_vecs, dests)) {
        return false;
    }
    m->msix_enabled = true;
    m->msix_vectors = vector_count;
    if (m->common_cfg) {
        mmio_w16(m->common_cfg + VCFG_MSIX_CONFIG, 0);
    }
    return true;
}

bool virtio_modern_init_features(virtio_modern_dev_t *m, u64 wanted_features, u64 *negotiated_out) {
    if (!m || !m->pci || !m->common_cfg) return false;

    pci_enable_mmio(m->pci);
    pci_enable_bus_master(m->pci);

    /* Reset device and wait for status == 0 */
    virtio_modern_set_status(m, 0);
    for (u32 i = 0; i < 100000; i++) {
        if (virtio_modern_get_status(m) == 0) break;
        __asm__ volatile ("pause");
    }

    virtio_modern_set_status(m, VIRTIO_STATUS_ACKNOWLEDGE);
    virtio_modern_set_status(m, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);

    mmio_w32(m->common_cfg + VCFG_DEV_FEAT_SEL, 0);
    u32 dev_lo = mmio_r32(m->common_cfg + VCFG_DEV_FEAT);
    mmio_w32(m->common_cfg + VCFG_DEV_FEAT_SEL, 1);
    u32 dev_hi = mmio_r32(m->common_cfg + VCFG_DEV_FEAT);
    u64 dev_feat = ((u64)dev_hi << 32) | dev_lo;

    u64 offer = (wanted_features | VIRTIO_F_VERSION_1) & dev_feat;
    offer &= ~(u64)(VIRTIO_RING_F_INDIRECT_DESC | VIRTIO_RING_F_EVENT_IDX);
    if (!(offer & VIRTIO_F_VERSION_1)) {
        virtio_modern_set_status(m, VIRTIO_STATUS_FAILED);
        return false;
    }

    mmio_w32(m->common_cfg + VCFG_DRV_FEAT_SEL, 0);
    mmio_w32(m->common_cfg + VCFG_DRV_FEAT, (u32)(offer & 0xFFFFFFFFu));
    mmio_w32(m->common_cfg + VCFG_DRV_FEAT_SEL, 1);
    mmio_w32(m->common_cfg + VCFG_DRV_FEAT, (u32)(offer >> 32));

    u8 st = (u8)(virtio_modern_get_status(m) | VIRTIO_STATUS_FEATURES_OK);
    virtio_modern_set_status(m, st);
    if (!(virtio_modern_get_status(m) & VIRTIO_STATUS_FEATURES_OK)) {
        virtio_modern_set_status(m, VIRTIO_STATUS_FAILED);
        return false;
    }

    if (negotiated_out) *negotiated_out = offer;
    return true;
}

bool virtio_modern_setup_queue(virtio_modern_dev_t *m, u16 qidx, virtq_t *q,
                               u16 msix_entry, volatile u16 **notify_addr_out) {
    if (!m || !m->common_cfg || !q) return false;
    u16 num_q = mmio_r16(m->common_cfg + VCFG_NUM_QUEUES);
    if (qidx >= num_q) return false;

    mmio_w16(m->common_cfg + VCFG_Q_SELECT, qidx);
    u16 qsize = mmio_r16(m->common_cfg + VCFG_Q_SIZE);
    if (qsize < 2 || qsize > 4096) return false;

    u64 desc_bytes  = (u64)sizeof(virtq_desc_t) * qsize;
    u64 avail_bytes = 6 + (u64)sizeof(u16) * qsize;
    u64 used_off    = virtio_align_up(desc_bytes + avail_bytes, PAGE_SIZE);
    usize bytes     = virtio_ring_bytes(qsize);
    u64 phys        = pmm_alloc_pages(bytes / PAGE_SIZE);
    if (!phys) return false;

    void *base = vmm_phys_to_virt(phys);
    memset(base, 0, bytes);

    q->phys  = phys;
    q->bytes = bytes;
    q->size  = qsize;
    q->desc  = (virtq_desc_t *)base;
    q->avail = (virtq_avail_t *)((u8 *)base + desc_bytes);
    q->used  = (virtq_used_t *)((u8 *)base + used_off);

    mmio_w64_split(m->common_cfg + VCFG_Q_DESC_LO, phys);
    mmio_w64_split(m->common_cfg + VCFG_Q_DRV_LO, phys + desc_bytes);
    mmio_w64_split(m->common_cfg + VCFG_Q_DEV_LO, phys + used_off);

    if (m->msix_enabled && msix_entry < m->msix_vectors) {
        mmio_w16(m->common_cfg + VCFG_Q_MSIX_VEC, msix_entry);
    } else {
        mmio_w16(m->common_cfg + VCFG_Q_MSIX_VEC, VIRTIO_MSI_NO_VECTOR);
    }

    u16 notify_off = mmio_r16(m->common_cfg + VCFG_Q_NOTIFY_OFF);
    if (notify_addr_out) {
        *notify_addr_out = (volatile u16 *)(m->notify_cfg + ((usize)notify_off * m->notify_off_multiplier));
    }

    mmio_w16(m->common_cfg + VCFG_Q_ENABLE, 1);
    return true;
}

void virtio_modern_notify(volatile u16 *notify_addr, u16 qidx) {
    if (notify_addr) {
        __asm__ volatile ("mfence" ::: "memory");
        *notify_addr = qidx;
    }
}

u8 virtio_modern_read_isr(virtio_modern_dev_t *m) {
    if (!m || !m->isr_cfg) return 0;
    return mmio_r8(m->isr_cfg);
}

u8 virtio_modern_dev_read8(virtio_modern_dev_t *m, u32 off) {
    if (!m || !m->device_cfg || off >= m->device_cfg_len) return 0;
    return mmio_r8(m->device_cfg + off);
}

u16 virtio_modern_dev_read16(virtio_modern_dev_t *m, u32 off) {
    if (!m || !m->device_cfg || off + 1 >= m->device_cfg_len) return 0;
    return mmio_r16(m->device_cfg + off);
}

u32 virtio_modern_dev_read32(virtio_modern_dev_t *m, u32 off) {
    if (!m || !m->device_cfg || off + 3 >= m->device_cfg_len) return 0;
    return mmio_r32(m->device_cfg + off);
}

u64 virtio_modern_dev_read64(virtio_modern_dev_t *m, u32 off) {
    u64 lo = virtio_modern_dev_read32(m, off);
    u64 hi = virtio_modern_dev_read32(m, off + 4);
    return lo | (hi << 32);
}

void virtio_modern_dev_write16(virtio_modern_dev_t *m, u32 off, u16 val) {
    if (!m || !m->device_cfg || off + 1 >= m->device_cfg_len) return;
    mmio_w16(m->device_cfg + off, val);
}

void virtio_modern_dev_write32(virtio_modern_dev_t *m, u32 off, u32 val) {
    if (!m || !m->device_cfg || off + 3 >= m->device_cfg_len) return;
    mmio_w32(m->device_cfg + off, val);
}
