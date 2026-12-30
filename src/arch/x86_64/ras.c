/* ============================================================================
 * YamKernel — CPU/Memory RAS (#MC vector 18, EDAC, Bad-Page Offlining, PCIe AER)
 * ============================================================================ */
#include "ras.h"
#include "msr.h"
#include "cpuid.h"
#include "../drivers/bus/pci.h"
#include "../../lib/kprintf.h"
#include "../../lib/klog.h"
#include "../../lib/string.h"
#include "../../mem/pmm.h"
#include "../../sched/sched.h"
#include "../../security/audit.h"
#include <nexus/panic.h>

#define MCI_STATUS_VAL      (1ULL << 63)
#define MCI_STATUS_OVER     (1ULL << 62)
#define MCI_STATUS_UC       (1ULL << 61)
#define MCI_STATUS_EN       (1ULL << 60)
#define MCI_STATUS_MISCV    (1ULL << 59)
#define MCI_STATUS_ADDRV    (1ULL << 58)
#define MCI_STATUS_PCC      (1ULL << 57)

#define PCIE_EXT_CAP_AER    0x0001u
#define PCIE_CAP_ID_EXP     0x10u
#define AER_UNCORR_STATUS   0x04u
#define AER_UNCORR_MASK     0x08u
#define AER_CORR_STATUS     0x10u
#define AER_CORR_MASK       0x14u
#define AER_HDR_LOG0        0x1Cu

static ras_stats_t g_ras;
static u16 g_aer_devs[32]; /* packed (bus<<8)|slot */
static pci_device_t *g_aer_ptrs[32];
static u16 g_aer_caps[32];
static u32 g_aer_count;

/* Lock-free pending queue for asynchronous #MC (IST=1) events so we never
 * acquire PMM or audit spinlocks inside an interrupt-stack handler. */
#define RAS_PENDING_CAP 8u
static volatile u64 g_pending_mce_phys[RAS_PENDING_CAP];
static volatile u8  g_pending_mce_uc[RAS_PENDING_CAP];
static volatile u8  g_pending_mce_addrv[RAS_PENDING_CAP];
static volatile u32 g_pending_mce_head;
static volatile u32 g_pending_mce_tail;

static void ras_enqueue_pending_mce(u64 page_phys, bool uc, bool addrv) {
    u32 head = __atomic_load_n(&g_pending_mce_head, __ATOMIC_RELAXED);
    u32 tail = __atomic_load_n(&g_pending_mce_tail, __ATOMIC_ACQUIRE);
    if ((u32)(head - tail) >= RAS_PENDING_CAP) return;
    u32 slot = head & (RAS_PENDING_CAP - 1u);
    g_pending_mce_phys[slot] = page_phys;
    g_pending_mce_uc[slot] = uc ? 1u : 0u;
    g_pending_mce_addrv[slot] = addrv ? 1u : 0u;
    __atomic_store_n(&g_pending_mce_head, head + 1u, __ATOMIC_RELEASE);
}

static void ras_drain_pending_mce(void) {
    for (;;) {
        u32 tail = __atomic_load_n(&g_pending_mce_tail, __ATOMIC_RELAXED);
        u32 head = __atomic_load_n(&g_pending_mce_head, __ATOMIC_ACQUIRE);
        if (tail == head) break;
        if (!__atomic_compare_exchange_n(&g_pending_mce_tail, &tail, tail + 1u, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            continue;
        }
        u32 slot = tail & (RAS_PENDING_CAP - 1u);
        u64 page_phys = g_pending_mce_phys[slot];
        bool uc = g_pending_mce_uc[slot] != 0;
        bool addrv = g_pending_mce_addrv[slot] != 0;
        if (addrv && page_phys != 0) {
            if (pmm_pfn_valid(page_phys >> PAGE_SHIFT)) {
                (void)pmm_offline_page(page_phys, uc);
            } else {
                kprintf("[RAS-MCE] address 0x%lx outside managed RAM (logged only)\n",
                        (unsigned long)page_phys);
            }
        }
        u64 pid = 0;
        u32 uid = 0;
        task_t *cur = sched_current();
        if (cur) { pid = cur->id; uid = cur->uid; }
        audit_log(uc ? "RAS_MCE_UE" : "RAS_MCE_CE", pid, uid,
                  uc ? "uncorrected machine check error" : "corrected ECC/MCE error");
    }
}

void ras_get_stats(ras_stats_t *out) {
    ras_drain_pending_mce();
    if (!out) return;
    *out = g_ras;
    out->pages_offlined = pmm_poisoned_page_count();
}

static void ras_record_mce(u32 bank, u64 status, u64 addr, bool uc, bool pcc, bool in_mce) {
    __atomic_fetch_add(&g_ras.mce_total, 1ULL, __ATOMIC_RELAXED);
    if (uc) __atomic_fetch_add(&g_ras.edac_ue_count, 1ULL, __ATOMIC_RELAXED);
    else    __atomic_fetch_add(&g_ras.edac_ce_count, 1ULL, __ATOMIC_RELAXED);

    kprintf("[RAS-MCE] bank=%u status=0x%016lx addr=0x%016lx type=%s pcc=%u mcacod=0x%04lx\n",
            bank, (unsigned long)status, (unsigned long)addr,
            uc ? "UE" : "CE", pcc ? 1u : 0u, (unsigned long)(status & 0xFFFFu));

    bool addrv = ((status & MCI_STATUS_ADDRV) != 0) && (addr != 0);
    u64 page_phys = addrv ? (addr & ~0xFFFULL) : 0;
    if (addrv) {
        __atomic_store_n(&g_ras.last_poison_phys, page_phys, __ATOMIC_RELEASE);
    }

    if (in_mce) {
        /* Defer spinlock-taking page offlining & audit logging out of IST=1 #MC. */
        ras_enqueue_pending_mce(page_phys, uc, addrv);
        return;
    }

    if (addrv) {
        if (pmm_pfn_valid(page_phys >> PAGE_SHIFT)) {
            (void)pmm_offline_page(page_phys, uc);
        } else {
            kprintf("[RAS-MCE] address 0x%lx outside managed RAM (logged only)\n",
                    (unsigned long)page_phys);
        }
    }
    u64 pid = 0;
    u32 uid = 0;
    task_t *cur = sched_current();
    if (cur) { pid = cur->id; uid = cur->uid; }
    audit_log(uc ? "RAS_MCE_UE" : "RAS_MCE_CE", pid, uid,
              uc ? "uncorrected machine check error" : "corrected ECC/MCE error");
}

void ras_handle_mce(interrupt_frame_t *frame) {
    u64 mcg_status = 0;
    bool handled_any = false;
    bool fatal_kernel = false;
    bool fatal_user = false;

    if (g_ras.mca_supported) {
        mcg_status = rdmsr(MSR_IA32_MCG_STATUS);
        for (u32 b = 0; b < g_ras.bank_count; b++) {
            u64 st = rdmsr(MSR_IA32_MC0_STATUS + (b * 4u));
            if (!(st & MCI_STATUS_VAL)) continue;
            handled_any = true;
            u64 addr = (st & MCI_STATUS_ADDRV) ? rdmsr(MSR_IA32_MC0_ADDR + (b * 4u)) : 0;
            bool uc = (st & MCI_STATUS_UC) != 0;
            bool pcc = (st & MCI_STATUS_PCC) != 0;
            ras_record_mce(b, st, addr, uc, pcc, true);
            /* Clear bank status & global MCIP so future MCEs can fire cleanly */
            wrmsr(MSR_IA32_MC0_STATUS + (b * 4u), 0);
            if (uc && pcc) {
                if (frame && (frame->cs & 0x3u) == 0x3u) fatal_user = true;
                else fatal_kernel = true;
            }
        }
        if (mcg_status != 0) wrmsr(MSR_IA32_MCG_STATUS, 0);
    }

    if (!handled_any) {
        kprintf("[RAS-MCE] spurious/unknown #MC rip=0x%lx\n",
                frame ? (unsigned long)frame->rip : 0UL);
    }
    if (fatal_kernel) {
        kpanic_with_frame(frame, "Unrecoverable Machine Check Exception (UC+PCC=1)");
    }
    if (fatal_user) {
        task_t *cur = sched_current();
        if (cur) {
            kprintf("[RAS-MCE] killing user task '%s' (pid=%lu) on unrecoverable #MC\n",
                    cur->name, cur->id);
            sched_exit_current(135);
            for (;;) { sched_yield(); __asm__ volatile("hlt"); }
        }
    }
}

int ras_inject_ecc(u64 phys_addr, bool uncorrectable) {
    u64 st = MCI_STATUS_VAL | MCI_STATUS_ADDRV | (uncorrectable ? MCI_STATUS_UC : 0ULL) | 0x00C0ULL;
    u64 page = phys_addr & ~0xFFFULL;
    if (page == 0) {
        u64 tmp = pmm_alloc_page();
        if (!tmp) return -1;
        page = tmp;
    }
    ras_record_mce(0, st, page, uncorrectable, false, false);
    return 0;
}

static void ras_aer_recover(pci_device_t *dev, u16 aer_cap) {
    u8 pcie_cap = pci_find_capability(dev, PCIE_CAP_ID_EXP);
    if (!pcie_cap) return;
    /* Initiate Function-Level Reset (FLR) if Device Capabilities bit 28 set */
    u32 devcap = pci_read_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(pcie_cap + 4));
    if (devcap & (1u << 28)) {
        u16 devctl = pci_read_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(pcie_cap + 8));
        pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func, (u8)(pcie_cap + 8),
                     (u16)(devctl | (1u << 15)));
        for (u32 i = 0; i < 100000u; i++) __asm__ volatile("pause");
        __atomic_fetch_add(&g_ras.aer_resets, 1ULL, __ATOMIC_RELAXED);
        kprintf("[RAS-AER] FLR recovery completed on %02x:%02x.%u (cap=0x%x)\n",
                dev->bus, dev->slot, dev->func, aer_cap);
    }
}

void ras_aer_poll(void) {
    ras_drain_pending_mce();
    for (u32 i = 0; i < g_aer_count; i++) {
        pci_device_t *d = g_aer_ptrs[i];
        u16 cap = g_aer_caps[i];
        if (!d || !cap) continue;
        u32 corr = pci_read_ext_32((u8)d->bus, (u8)d->slot, (u8)d->func, (u16)(cap + AER_CORR_STATUS));
        if (corr && corr != 0xFFFFFFFFu) {
            __atomic_fetch_add(&g_ras.aer_correctable, 1ULL, __ATOMIC_RELAXED);
            pci_write_ext_32((u8)d->bus, (u8)d->slot, (u8)d->func, (u16)(cap + AER_CORR_STATUS), corr);
            kprintf("[RAS-AER] correctable error 0x%x cleared on %02x:%02x.%u\n",
                    corr, d->bus, d->slot, d->func);
        }
        u32 uncorr = pci_read_ext_32((u8)d->bus, (u8)d->slot, (u8)d->func, (u16)(cap + AER_UNCORR_STATUS));
        if (uncorr && uncorr != 0xFFFFFFFFu) {
            u32 hdr0 = pci_read_ext_32((u8)d->bus, (u8)d->slot, (u8)d->func, (u16)(cap + AER_HDR_LOG0));
            __atomic_fetch_add(&g_ras.aer_uncorrectable, 1ULL, __ATOMIC_RELAXED);
            pci_write_ext_32((u8)d->bus, (u8)d->slot, (u8)d->func, (u16)(cap + AER_UNCORR_STATUS), uncorr);
            kprintf("[RAS-AER] uncorrectable error 0x%x hdr0=0x%x on %02x:%02x.%u\n",
                    uncorr, hdr0, d->bus, d->slot, d->func);
            ras_aer_recover(d, cap);
        }
    }
}

void ras_init(void) {
    memset(&g_ras, 0, sizeof(g_ras));
    g_aer_count = 0;

    u32 a = 0, b = 0, c = 0, d = 0;
    cpuid_raw(1, 0, &a, &b, &c, &d);
    g_ras.mce_supported = (d & (1u << 7)) != 0;
    g_ras.mca_supported = (d & (1u << 14)) != 0;

    if (g_ras.mce_supported) {
        write_cr4(read_cr4() | CR4_MCE);
    }
    if (g_ras.mca_supported) {
        u64 mcg_cap = rdmsr(MSR_IA32_MCG_CAP);
        u32 banks = (u32)(mcg_cap & 0xFFu);
        if (banks > 32u) banks = 32u;
        g_ras.bank_count = banks;
        /* Clear any stale boot-time bank status registers */
        for (u32 i = 0; i < banks; i++) {
            wrmsr(MSR_IA32_MC0_STATUS + (i * 4u), 0);
        }
        wrmsr(MSR_IA32_MCG_STATUS, 0);
    }

    /* Scan PCIe devices for AER extended capability (0x0001) */
    for (u32 i = 0; i < pci_device_count() && g_aer_count < 32u; i++) {
        pci_device_t *dev = pci_device_at(i);
        if (!dev || !dev->has_ecam) continue;
        u16 aer = pci_find_ext_capability(dev, PCIE_EXT_CAP_AER);
        if (aer) {
            g_aer_ptrs[g_aer_count] = dev;
            g_aer_caps[g_aer_count] = aer;
            g_aer_devs[g_aer_count] = (u16)((dev->bus << 8) | dev->slot);
            g_aer_count++;
            /* Enable AER reporting bits in PCIe Device Control (0x08) */
            u8 pcie_cap = pci_find_capability(dev, PCIE_CAP_ID_EXP);
            if (pcie_cap) {
                u16 devctl = pci_read_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                                         (u8)(pcie_cap + 8));
                pci_write_16((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                             (u8)(pcie_cap + 8), (u16)(devctl | 0x000Fu));
            }
            /* Clear residual AER status */
            pci_write_ext_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                             (u16)(aer + AER_CORR_STATUS), 0xFFFFFFFFu);
            pci_write_ext_32((u8)dev->bus, (u8)dev->slot, (u8)dev->func,
                             (u16)(aer + AER_UNCORR_STATUS), 0xFFFFFFFFu);
        }
    }
    g_ras.aer_devices = g_aer_count;

    kprintf("[RAS] MCE/MCA initialized: mce=%u mca=%u banks=%u aer_devices=%u\n",
            g_ras.mce_supported ? 1u : 0u,
            g_ras.mca_supported ? 1u : 0u,
            g_ras.bank_count, g_aer_count);
}
