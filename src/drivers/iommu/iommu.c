/* ============================================================================
 * YamKernel — Intel VT-d (DMAR) & AMD-Vi (IVRS) Hardware IOMMU Driver
 * ============================================================================ */
#include "iommu.h"
#include "../bus/pci.h"
#include "../../cpu/acpi.h"
#include "../../cpu/tsc.h"
#include "../../lib/kprintf.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../mem/vmm.h"

/* Intel VT-d MMIO register offsets */
#define VTD_VER_REG     0x00u
#define VTD_CAP_REG     0x08u
#define VTD_ECAP_REG    0x10u
#define VTD_GCMD_REG    0x18u
#define VTD_GSTS_REG    0x1Cu
#define VTD_RTADDR_REG  0x20u
#define VTD_CCMD_REG    0x28u
#define VTD_FSTS_REG    0x34u
#define VTD_FECTL_REG   0x38u
#define VTD_PMEN_REG    0x64u

#define VTD_GCMD_TE     (1u << 31)
#define VTD_GCMD_SRTP   (1u << 30)
#define VTD_GCMD_WBF    (1u << 27)
#define VTD_GSTS_TES    (1u << 31)
#define VTD_GSTS_RTPS   (1u << 30)
#define VTD_GSTS_WBFS   (1u << 27)

#define VTD_CCMD_ICC    (1ULL << 63)
#define VTD_CCMD_GLOBAL (1ULL << 61)
#define VTD_IOTLB_IVT   (1ULL << 63)
#define VTD_IOTLB_GLOBAL (1ULL << 60)

#define VTD_SLPT_R      (1ULL << 0)
#define VTD_SLPT_W      (1ULL << 1)
#define VTD_SLPT_PS     (1ULL << 7)

/* QEMU PCI edu device (1234:11e8) for real DMA isolation verification */
#define QEMU_EDU_VENDOR 0x1234u
#define QEMU_EDU_DEVICE 0x11e8u
#define EDU_DMA_SRC     0x80u
#define EDU_DMA_DST     0x88u
#define EDU_DMA_CNT     0x90u
#define EDU_DMA_CMD     0x98u
#define EDU_INT_MEM     0x40000ULL

static volatile u8 *g_vtd_mmio = NULL;
static spinlock_t g_iommu_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_IOMMU, "iommu");
static iommu_status_t g_status;

static u64 *g_root_table = NULL;
static u64  g_root_phys  = 0;
static u64 *g_ctx_tables[256];
static u64  g_ctx_phys[256];

static u64 *g_dom1_pml4 = NULL; /* Host device domain */
static u64  g_dom1_phys = 0;
static u64 *g_dom2_pml4 = NULL; /* Isolated sandbox domain */
static u64  g_dom2_phys = 0;
static u8   g_aw_code   = 2;    /* 2 = 4-level 48-bit, 1 = 3-level 39-bit */
static u32  g_fro_off   = 0;
static u32  g_iro_off   = 0;
static u32  g_nfr       = 1;

static inline u32 vtd_r32(u32 off) {
    return *(volatile u32 *)(g_vtd_mmio + off);
}
static inline void vtd_w32(u32 off, u32 val) {
    *(volatile u32 *)(g_vtd_mmio + off) = val;
}
static inline u64 vtd_r64(u32 off) {
    u32 lo = *(volatile u32 *)(g_vtd_mmio + off);
    u32 hi = *(volatile u32 *)(g_vtd_mmio + off + 4);
    return ((u64)hi << 32) | lo;
}
static inline void vtd_w64(u32 off, u64 val) {
    *(volatile u32 *)(g_vtd_mmio + off) = (u32)(val & 0xFFFFFFFFu);
    *(volatile u32 *)(g_vtd_mmio + off + 4) = (u32)(val >> 32);
}

static u64 *alloc_zero_table(u64 *phys_out) {
    u64 phys = pmm_alloc_page();
    if (!phys) return NULL;
    u64 *va = (u64 *)vmm_phys_to_virt(phys);
    memset(va, 0, PAGE_SIZE);
    if (phys_out) *phys_out = phys;
    return va;
}

static bool slpt_map_page(u64 *top, u8 levels, u64 iova, u64 phys, bool rw) {
    if (!top) return false;
    u64 perm = VTD_SLPT_R | (rw ? VTD_SLPT_W : 0ULL);
    u64 *cur = top;
    for (int lvl = (int)levels; lvl >= 2; lvl--) {
        u32 shift = (u32)(12 + (lvl - 1) * 9);
        u32 idx = (u32)((iova >> shift) & 0x1FFu);
        if (!(cur[idx] & VTD_SLPT_R)) {
            u64 np = 0;
            u64 *nt = alloc_zero_table(&np);
            if (!nt) return false;
            cur[idx] = np | VTD_SLPT_R | VTD_SLPT_W;
        }
        cur = (u64 *)vmm_phys_to_virt(cur[idx] & ~0xFFFULL);
    }
    u32 pt_idx = (u32)((iova >> 12) & 0x1FFu);
    cur[pt_idx] = (phys & ~0xFFFULL) | perm;
    return true;
}

static bool slpt_map_2m(u64 *top, u8 levels, u64 iova, u64 phys, bool rw) {
    if (!top) return false;
    u64 perm = VTD_SLPT_R | (rw ? VTD_SLPT_W : 0ULL);
    u64 *cur = top;
    for (int lvl = (int)levels; lvl >= 3; lvl--) {
        u32 shift = (u32)(12 + (lvl - 1) * 9);
        u32 idx = (u32)((iova >> shift) & 0x1FFu);
        if (!(cur[idx] & VTD_SLPT_R)) {
            u64 np = 0;
            u64 *nt = alloc_zero_table(&np);
            if (!nt) return false;
            cur[idx] = np | VTD_SLPT_R | VTD_SLPT_W;
        }
        cur = (u64 *)vmm_phys_to_virt(cur[idx] & ~0xFFFULL);
    }
    u32 pd_idx = (u32)((iova >> 21) & 0x1FFu);
    cur[pd_idx] = (phys & ~0x1FFFFFULL) | perm | VTD_SLPT_PS;
    return true;
}

static void slpt_unmap_page(u64 *top, u8 levels, u64 iova) {
    if (!top) return;
    u64 *cur = top;
    for (int lvl = (int)levels; lvl >= 2; lvl--) {
        u32 shift = (u32)(12 + (lvl - 1) * 9);
        u32 idx = (u32)((iova >> shift) & 0x1FFu);
        if (!(cur[idx] & VTD_SLPT_R)) return;
        cur = (u64 *)vmm_phys_to_virt(cur[idx] & ~0xFFFULL);
    }
    u32 pt_idx = (u32)((iova >> 12) & 0x1FFu);
    cur[pt_idx] = 0;
}

static void vtd_invalidate_all(void) {
    if (!g_vtd_mmio) return;
    if (g_status.cap_reg & (1ULL << 4)) {
        u32 gsts = vtd_r32(VTD_GSTS_REG) & 0x96FFFFFFu;
        vtd_w32(VTD_GCMD_REG, gsts | VTD_GCMD_WBF);
        for (u32 t = 0; t < 100000; t++) {
            if (!(vtd_r32(VTD_GSTS_REG) & VTD_GSTS_WBFS)) break;
        }
    }
    vtd_w64(VTD_CCMD_REG, VTD_CCMD_ICC | VTD_CCMD_GLOBAL);
    for (u32 t = 0; t < 100000; t++) {
        if (!(vtd_r64(VTD_CCMD_REG) & VTD_CCMD_ICC)) break;
    }
    if (g_iro_off) {
        vtd_w64(g_iro_off + 8u, VTD_IOTLB_IVT | VTD_IOTLB_GLOBAL);
        for (u32 t = 0; t < 100000; t++) {
            if (!(vtd_r64(g_iro_off + 8u) & VTD_IOTLB_IVT)) break;
        }
    }
}

static void vtd_set_context(u8 bus, u8 dev, u8 func, u64 slpt_phys, u16 domain_id) {
    if (!g_root_table) return;
    if (!g_ctx_tables[bus]) {
        g_ctx_tables[bus] = alloc_zero_table(&g_ctx_phys[bus]);
        if (!g_ctx_tables[bus]) return;
        g_root_table[(u32)bus * 2u + 0] = g_ctx_phys[bus] | 1ULL;
        g_root_table[(u32)bus * 2u + 1] = 0ULL;
    }
    u32 devfn = ((u32)(dev & 0x1Fu) << 3) | (func & 0x7u);
    g_ctx_tables[bus][devfn * 2u + 0] = (slpt_phys & ~0xFFFULL) | 1ULL;
    g_ctx_tables[bus][devfn * 2u + 1] = ((u64)domain_id << 8) | (u64)g_aw_code;
}

static bool vtd_pop_fault(u64 *addr_out, u32 *reason_out, u16 *sid_out) {
    if (!g_vtd_mmio) return false;
    u32 fsts = vtd_r32(VTD_FSTS_REG);
    bool saw = (fsts & (1u << 1)) != 0;
    for (u32 i = 0; i < g_nfr && i < 16; i++) {
        u32 off = g_fro_off + i * 16u;
        u64 hi = vtd_r64(off + 8u);
        if (hi & (1ULL << 63)) {
            u64 lo = vtd_r64(off);
            if (addr_out)   *addr_out = lo & ~0xFFFULL;
            if (reason_out) *reason_out = (u32)((hi >> 32) & 0xFFu);
            if (sid_out)    *sid_out = (u16)(hi & 0xFFFFu);
            vtd_w64(off + 8u, (1ULL << 63)); /* RW1C fault bit */
            vtd_w32(VTD_FSTS_REG, fsts | 0x3u);
            return true;
        }
    }
    return saw;
}

void iommu_init(void) {
    memset(&g_status, 0, sizeof(g_status));
    const acpi_info_t *ai = acpi_get();
    if (!ai) return;

    if (ai->has_ivrs) {
        g_status.ivrs_detected = true;
        kprintf_color(0xFF00FF88, "[IOMMU] AMD-Vi (IVRS) hardware detected at 0x%lx\n",
                      ai->ivrs_base_addr);
    }

    if (ai->dmar_count == 0 || ai->dmar[0].base_addr == 0) {
        if (!ai->has_ivrs) {
            kprintf_color(0xFF888888, "[IOMMU] No ACPI DMAR/IVRS table (QEMU pc without intel-iommu)\n");
        }
        return;
    }

    g_status.drhd_base = ai->dmar[0].base_addr;
    g_vtd_mmio = (volatile u8 *)vmm_iomap(g_status.drhd_base, PAGE_SIZE);
    if (!g_vtd_mmio) return;

    u32 ver  = vtd_r32(VTD_VER_REG);
    u64 cap  = vtd_r64(VTD_CAP_REG);
    u64 ecap = vtd_r64(VTD_ECAP_REG);
    g_status.cap_reg  = cap;
    g_status.ecap_reg = ecap;
    g_fro_off = (u32)(((cap >> 24) & 0x3FFu) * 16u);
    g_nfr     = (u32)(((cap >> 40) & 0xFFu) + 1u);
    g_iro_off = (u32)(((ecap >> 8) & 0x3FFu) * 16u);

    u32 sagaw = (u32)((cap >> 8) & 0x1Fu);
    if (sagaw & (1u << 2)) {
        g_aw_code = 2; /* 48-bit 4-level */
        g_status.agaw_bits = 48;
    } else if (sagaw & (1u << 1)) {
        g_aw_code = 1; /* 39-bit 3-level */
        g_status.agaw_bits = 39;
    } else {
        kprintf_color(0xFFFF3333, "[IOMMU] Unsupported VT-d SAGAW=0x%x\n", sagaw);
        return;
    }
    u8 levels = (g_aw_code == 2) ? 4 : 3;

    g_root_table = alloc_zero_table(&g_root_phys);
    g_dom1_pml4  = alloc_zero_table(&g_dom1_phys);
    g_dom2_pml4  = alloc_zero_table(&g_dom2_phys);
    if (!g_root_table || !g_dom1_pml4 || !g_dom2_pml4) return;

    /* Domain 1: Host DMA domain covering physical RAM (keeping physical page 0 unmapped) */
    u64 max_ram = pmm_max_pfn() * PAGE_SIZE;
    if (max_ram < 0x100000000ULL) max_ram = 0x100000000ULL;
    if (max_ram > 0x2000000000ULL) max_ram = 0x2000000000ULL; /* cap 128G if sparse */
    for (u64 p = PAGE_SIZE; p < 0x200000ULL; p += PAGE_SIZE) {
        slpt_map_page(g_dom1_pml4, levels, p, p, true);
    }
    for (u64 p = 0x200000ULL; p < max_ram; p += 0x200000ULL) {
        slpt_map_2m(g_dom1_pml4, levels, p, p, true);
    }
    /* LAPIC MSI window (0xFEE00000) so MSI/MSI-X writes pass cleanly */
    slpt_map_2m(g_dom1_pml4, levels, 0xFEE00000ULL, 0xFEE00000ULL, true);

    /* Attach all discovered PCI devices to Domain 1 except QEMU edu sandbox probe */
    pci_device_t *edu = pci_get_device(QEMU_EDU_VENDOR, QEMU_EDU_DEVICE);
    u32 n_pci = pci_device_count();
    for (u32 i = 0; i < n_pci; i++) {
        pci_device_t *d = pci_device_at(i);
        if (!d) continue;
        if (edu && d == edu) {
            vtd_set_context((u8)d->bus, (u8)d->slot, (u8)d->func, g_dom2_phys, 2u);
        } else {
            vtd_set_context((u8)d->bus, (u8)d->slot, (u8)d->func, g_dom1_phys, 1u);
        }
    }
    /* Ensure bus 0 root slots exist */
    if (!g_ctx_tables[0]) {
        vtd_set_context(0, 0, 0, g_dom1_phys, 1u);
    }

    /* Disable PMEN protected memory if enabled by firmware */
    u32 pmen = vtd_r32(VTD_PMEN_REG);
    if (pmen & (1u << 31)) {
        vtd_w32(VTD_PMEN_REG, 0);
    }

    /* Program Root Table Pointer & Enable Translation (TE) */
    vtd_w64(VTD_RTADDR_REG, g_root_phys);
    u32 gsts = vtd_r32(VTD_GSTS_REG) & 0x96FFFFFFu;
    vtd_w32(VTD_GCMD_REG, gsts | VTD_GCMD_SRTP);
    for (u32 t = 0; t < 200000; t++) {
        if (vtd_r32(VTD_GSTS_REG) & VTD_GSTS_RTPS) break;
    }
    vtd_invalidate_all();

    gsts = vtd_r32(VTD_GSTS_REG) & 0x96FFFFFFu;
    vtd_w32(VTD_GCMD_REG, gsts | VTD_GCMD_TE);
    for (u32 t = 0; t < 200000; t++) {
        if (vtd_r32(VTD_GSTS_REG) & VTD_GSTS_TES) break;
    }

    g_status.vtd_active = (vtd_r32(VTD_GSTS_REG) & VTD_GSTS_TES) != 0;
    kprintf_color(g_status.vtd_active ? 0xFF00FF88 : 0xFFFF3333,
                  "[IOMMU] Intel VT-d rev=%u.%u base=0x%lx AGAW=%u TE=%d (edu_isolated=%d)\n",
                  (ver >> 4) & 0xFu, ver & 0xFu, g_status.drhd_base,
                  g_status.agaw_bits, g_status.vtd_active ? 1 : 0, edu ? 1 : 0);
}

bool iommu_sandbox_map_page(u64 iova, u64 phys, bool writable) {
    if (!g_dom2_pml4) return false;
    u64 fl = spin_lock_irqsave(&g_iommu_lock);
    u8 levels = (g_aw_code == 2) ? 4 : 3;
    bool ok = slpt_map_page(g_dom2_pml4, levels, iova, phys, writable);
    vtd_invalidate_all();
    spin_unlock_irqrestore(&g_iommu_lock, fl);
    return ok;
}

void iommu_sandbox_unmap_page(u64 iova) {
    if (!g_dom2_pml4) return;
    u64 fl = spin_lock_irqsave(&g_iommu_lock);
    u8 levels = (g_aw_code == 2) ? 4 : 3;
    slpt_unmap_page(g_dom2_pml4, levels, iova);
    vtd_invalidate_all();
    spin_unlock_irqrestore(&g_iommu_lock, fl);
}

void iommu_get_status(iommu_status_t *out) {
    if (out) *out = g_status;
}

static void edu_wait_dma(volatile u8 *mmio, u32 timeout_ms) {
    u64 start = clock_monotonic_ns();
    u64 limit = (u64)timeout_ms * 1000000ULL;
    while ((clock_monotonic_ns() - start) < limit) {
        if ((*(volatile u32 *)(mmio + EDU_DMA_CMD) & 1u) == 0) return;
        __asm__ volatile("pause");
    }
}

void iommu_self_test(void) {
    if (!g_status.vtd_active) return;
    pci_device_t *edu = pci_get_device(QEMU_EDU_VENDOR, QEMU_EDU_DEVICE);
    if (!edu) {
        kprintf_color(0xFF88DDFF, "[IOMMU] VT-d active (no QEMU edu device for DMA fault probe)\n");
        return;
    }

    pci_bar_t bar;
    if (!pci_read_bar(edu, 0, &bar) || bar.base == 0) {
        kprintf_color(0xFFFFAA33, "[IOMMU] QEMU edu BAR0 unavailable\n");
        return;
    }
    pci_enable_mmio(edu);
    pci_enable_bus_master(edu);

    volatile u8 *mmio = (volatile u8 *)vmm_iomap(bar.base, PAGE_SIZE);
    if (!mmio) return;

    u64 dma_phys = pmm_alloc_page();
    if (!dma_phys) return;
    u8 *dma_va = (u8 *)vmm_phys_to_virt(dma_phys);
    memset(dma_va, 0xA5, 64);

    /* Clear any prior faults */
    u64 dummy_a = 0; u32 dummy_r = 0; u16 dummy_s = 0;
    vtd_pop_fault(&dummy_a, &dummy_r, &dummy_s);

    /* Keep both IOVAs inside edu's 28-bit default DMA mask (0x0FFFFFFF) */
    const u64 good_iova  = 0x0000000002000000ULL;
    const u64 rogue_iova = 0x0000000008000000ULL;
    iommu_sandbox_map_page(good_iova, dma_phys, true);

    /* 1. Assigned IOVA DMA (host -> edu -> different bytes -> host) must succeed.
     * QEMU edu schedules its DMA timer +100ms on QEMU_CLOCK_VIRTUAL, so wait via
     * clock_monotonic_ns() rather than an empty MMIO spin loop. */
    *(volatile u64 *)(mmio + EDU_DMA_SRC) = good_iova;
    *(volatile u64 *)(mmio + EDU_DMA_DST) = EDU_INT_MEM;
    *(volatile u64 *)(mmio + EDU_DMA_CNT) = 64u;
    *(volatile u32 *)(mmio + EDU_DMA_CMD) = 0x01u; /* RAM->DEV */
    edu_wait_dma(mmio, 350u);

    memset(dma_va, 0x00, 64);
    *(volatile u64 *)(mmio + EDU_DMA_SRC) = EDU_INT_MEM;
    *(volatile u64 *)(mmio + EDU_DMA_DST) = good_iova;
    *(volatile u64 *)(mmio + EDU_DMA_CNT) = 64u;
    *(volatile u32 *)(mmio + EDU_DMA_CMD) = 0x03u; /* DEV->RAM */
    edu_wait_dma(mmio, 350u);

    bool good_ok = true;
    for (u32 i = 0; i < 64; i++) {
        if (dma_va[i] != 0xA5) { good_ok = false; break; }
    }

    /* 2. Rogue DMA outside assigned IOVA MUST trigger VT-d fault */
    *(volatile u64 *)(mmio + EDU_DMA_SRC) = EDU_INT_MEM;
    *(volatile u64 *)(mmio + EDU_DMA_DST) = rogue_iova;
    *(volatile u64 *)(mmio + EDU_DMA_CNT) = 64u;
    *(volatile u32 *)(mmio + EDU_DMA_CMD) = 0x03u;
    edu_wait_dma(mmio, 350u);

    u64 faddr = 0; u32 freason = 0; u16 fsid = 0;
    bool faulted = false;
    u64 fwait = clock_monotonic_ns();
    while ((clock_monotonic_ns() - fwait) < 150000000ULL) {
        if (vtd_pop_fault(&faddr, &freason, &fsid)) {
            faulted = true;
            break;
        }
        __asm__ volatile("pause");
    }

    g_status.hardware_tested = true;
    g_status.rogue_dma_faulted = (good_ok && faulted && faddr == rogue_iova);
    g_status.fault_addr = faddr;
    g_status.fault_reason = freason;
    g_status.fault_sid = fsid;

    pmm_free_page(dma_phys);

    kprintf_color(g_status.rogue_dma_faulted ? 0xFF00FF88 : 0xFFFF3333,
                  "[IOMMU] Hardware VT-d isolation test: good_dma=%d faulted=%d fault_iova=0x%lx reason=0x%x sid=0x%x %s\n",
                  good_ok ? 1 : 0, faulted ? 1 : 0, faddr, freason, fsid,
                  g_status.rogue_dma_faulted ? "PASS" : "FAIL");
}
