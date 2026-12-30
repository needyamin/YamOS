/* ============================================================================
 * YamKernel — Virtual Memory Manager Implementation
 * v0.4.0: Refcounted mm_struct, 12-bit PCID, Synchronous Cross-CPU TLB Shootdown
 * 4-level page tables (PML4 -> PDPT -> PD -> PT) for x86_64
 * ============================================================================ */

#include "vmm.h"
#include "pmm.h"
#include "swap.h"
#include "heap.h"
#include "oom.h"
#include "reclaim.h"
#include "../cpu/apic.h"
#include "../cpu/msr.h"
#include "../cpu/percpu.h"
#include "../cpu/security.h"
#include "../cpu/smp.h"
#include "../fs/vfs.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../nexus/graph.h"
#include "../sched/sched.h"
#include "../sched/cgroup.h"

static u64 g_hhdm_offset = 0;
static u64 g_kaslr_slide = 0;
static u64 g_next_kernel_stack = 0xFFFFE10000000000ULL;
static u64 g_kstack_init_base  = 0xFFFFE10000000000ULL;
static u64 g_iomap_init_base   = 0xFFFFF00000000000ULL;
static spinlock_t g_kernel_vmm_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_MM, "kernel_vmm");
static yam_node_id_t g_jit_cap_node = 0;

void vmm_set_jit_cap_node(yam_node_id_t node_id) { g_jit_cap_node = node_id; }
yam_node_id_t vmm_jit_cap_node(void) { return g_jit_cap_node; }

static bool vmm_caller_has_jit_exec(task_t *t, mm_struct_t *mm) {
    if (!t || !mm) return false;
    if (mm->interp_text_start && t->syscall_rip >= mm->interp_text_start &&
        t->syscall_rip < mm->interp_text_end) {
        return true;
    }
    if (g_jit_cap_node == 0) return false;
    if (t->graph_node != TASK_GRAPH_NODE_INVALID &&
        yamgraph_has_permission(t->graph_node, g_jit_cap_node, YAM_PERM_EXEC)) {
        return true;
    }
    if (t->tg_leader && t->tg_leader->graph_node != TASK_GRAPH_NODE_INVALID &&
        yamgraph_has_permission(t->tg_leader->graph_node, g_jit_cap_node, YAM_PERM_EXEC)) {
        return true;
    }
    return false;
}

/** Canonical kernel page-table root captured once during vmm_init (BSP CR3). */
static u64 *g_kernel_pml4 = NULL;

/** Shared read+exec user signal-return trampoline page mapped at VMM_SIGTRAMP_VADDR. */
static u64 g_sigtramp_phys = 0;

/** Shared read-only zero page for anonymous read demand paging. */
static u64 g_zero_page_phys = 0;

/* Phase 4/5 VM fault & MADV telemetry */
static u64 g_stat_zero_faults   = 0;
static u64 g_stat_cow_faults    = 0;
static u64 g_stat_huge_faults   = 0;
static u64 g_stat_stack_grows   = 0;
static u64 g_stat_demand_faults = 0;
static u64 g_stat_madv_free_pages = 0;
static u64 g_stat_madv_free_reclaimed = 0;
static u64 g_stat_swap_out_pages = 0;
static u64 g_stat_swap_in_pages = 0;

static u64 vmm_swap_out_mm_locked(mm_struct_t *mm, u64 budget_pages);
static const vma_t *find_vma_locked(const mm_struct_t *mm, u64 addr);

/* Page-fault allocation failure injection (Phase 3 t5) */
static u32 g_fail_inject_remaining = 0;
static u64 g_fail_inject_fired = 0;

void vmm_fail_inject_set(u32 count) {
    __atomic_store_n(&g_fail_inject_remaining, count, __ATOMIC_RELEASE);
}

void vmm_fail_inject_get(u64 *fired, u32 *remaining) {
    if (fired) *fired = __atomic_load_n(&g_fail_inject_fired, __ATOMIC_RELAXED);
    if (remaining) *remaining = __atomic_load_n(&g_fail_inject_remaining, __ATOMIC_ACQUIRE);
}

static bool vmm_fail_inject_hit(void) {
    u32 cur = __atomic_load_n(&g_fail_inject_remaining, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&g_fail_inject_remaining, &cur, cur - 1u, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_fetch_add(&g_fail_inject_fired, 1, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}

static int vmm_rlimit_index(int resource) {
    switch (resource) {
    case YAM_RLIMIT_AS:    return 0;
    case YAM_RLIMIT_DATA:  return 1;
    case YAM_RLIMIT_NPROC: return 2;
    default:               return -1;
    }
}

bool vmm_mm_get_rlimit(mm_struct_t *mm, int resource, u64 *cur, u64 *max) {
    int idx = vmm_rlimit_index(resource);
    if (!mm || idx < 0) return false;
    if (cur) *cur = __atomic_load_n(&mm->rlimit_cur[idx], __ATOMIC_RELAXED);
    if (max) *max = __atomic_load_n(&mm->rlimit_max[idx], __ATOMIC_RELAXED);
    return true;
}

bool vmm_mm_set_rlimit(mm_struct_t *mm, int resource, u64 cur, u64 max) {
    int idx = vmm_rlimit_index(resource);
    if (!mm || idx < 0) return false;
    if (max == 0) max = ~0ULL;
    if (cur == ~0ULL) cur = 0; /* RLIM_INFINITY -> unlimited */
    if (cur != 0 && cur > max) return false;
    __atomic_store_n(&mm->rlimit_cur[idx], cur, __ATOMIC_RELEASE);
    __atomic_store_n(&mm->rlimit_max[idx], max, __ATOMIC_RELEASE);
    return true;
}

u64 vmm_mm_rlimit_nproc(mm_struct_t *mm) {
    if (!mm) return 0;
    u64 v = __atomic_load_n(&mm->rlimit_cur[2], __ATOMIC_RELAXED);
    return (v == ~0ULL) ? 0 : v;
}

static bool vmm_rlimit_limited(u64 limit) {
    return limit != 0 && limit < (~0ULL / 2ULL);
}

static mm_struct_t *g_mm_list = NULL;
static spinlock_t   g_mm_list_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_MM_LIST, "mm_list");

#define VMM_PTE_DIRTY_BIT (1ULL << 6)

static void vmm_account_rss_delta(mm_struct_t *mm, i64 delta_pages) {
    if (!mm || delta_pages == 0) return;
    if (delta_pages > 0) {
        __atomic_fetch_add(&mm->rss_pages, (u64)delta_pages, __ATOMIC_RELAXED);
    } else {
        u64 sub = (u64)(-delta_pages);
        for (;;) {
            u64 cur = __atomic_load_n(&mm->rss_pages, __ATOMIC_ACQUIRE);
            u64 next = (cur >= sub) ? (cur - sub) : 0;
            if (__atomic_compare_exchange_n(&mm->rss_pages, &cur, next, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                break;
            }
        }
    }
    task_t *cur_t = sched_current();
    if (cur_t && cur_t->mm == mm) {
        __atomic_store_n(&cur_t->rss_pages,
                         __atomic_load_n(&mm->rss_pages, __ATOMIC_RELAXED),
                         __ATOMIC_RELAXED);
    }
}

static u64 vmm_mm_reap_madv_free_locked(mm_struct_t *mm, u64 budget_pages) {
    if (!mm || !mm->pml4 || budget_pages == 0) return 0;
    u64 *pml4 = mm->pml4;
    u64 reclaimed = 0;
    u64 freed[64];
    u32 nf = 0;
    u64 first_va = 0;

    for (u64 i4 = 0; i4 < 256 && reclaimed < budget_pages; i4++) {
        if (!(pml4[i4] & VMM_FLAG_PRESENT)) continue;
        u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[i4] & 0x000FFFFFFFFFF000ULL);
        for (u64 i3 = 0; i3 < 512 && reclaimed < budget_pages; i3++) {
            if (!(pdpt[i3] & VMM_FLAG_PRESENT)) continue;
            u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[i3] & 0x000FFFFFFFFFF000ULL);
            for (u64 i2 = 0; i2 < 512 && reclaimed < budget_pages; i2++) {
                if (!(pd[i2] & VMM_FLAG_PRESENT) || (pd[i2] & VMM_FLAG_HUGE)) continue;
                u64 *pt = (u64 *)vmm_phys_to_virt(pd[i2] & 0x000FFFFFFFFFF000ULL);
                for (u64 i1 = 0; i1 < 512 && reclaimed < budget_pages; i1++) {
                    u64 pte = pt[i1];
                    if (!(pte & VMM_FLAG_PRESENT) || !(pte & VMM_FLAG_MADV_FREE)) continue;
                    /* If user wrote to page after madvise(MADV_FREE), CPU set Dirty bit (6): keep it! */
                    if (pte & VMM_PTE_DIRTY_BIT) {
                        pt[i1] = pte & ~VMM_FLAG_MADV_FREE;
                        for (;;) {
                            u64 mf = __atomic_load_n(&g_stat_madv_free_pages, __ATOMIC_RELAXED);
                            if (mf == 0 || __atomic_compare_exchange_n(&g_stat_madv_free_pages, &mf, mf - 1ULL,
                                                                         false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                                break;
                        }
                        continue;
                    }
                    u64 phys = pte & 0x000FFFFFFFFFF000ULL;
                    if ((pte & VMM_FLAG_DONT_FREE) || !phys || pmm_page_refcount(phys) > 1u) {
                        pt[i1] = pte & ~VMM_FLAG_MADV_FREE;
                        continue;
                    }
                    u64 va = (i4 << 39) | (i3 << 30) | (i2 << 21) | (i1 << 12);
                    pt[i1] = 0;
                    if (nf == 0) first_va = va;
                    freed[nf++] = phys;
                    reclaimed++;
                    if (nf >= 64) {
                        vmm_shootdown_mm_range(mm, first_va, va + PAGE_SIZE, false);
                        for (u32 k = 0; k < nf; k++) pmm_page_unref(freed[k]);
                        nf = 0;
                    }
                }
            }
        }
    }
    if (nf > 0) {
        vmm_shootdown_mm_all(mm);
        for (u32 k = 0; k < nf; k++) pmm_page_unref(freed[k]);
    }
    if (reclaimed > 0) {
        vmm_account_rss_delta(mm, -(i64)reclaimed);
        if (mm->owner_cg) {
            cgroup_uncharge_memory(mm->owner_cg, reclaimed * PAGE_SIZE);
            cgroup_charge_rss(mm->owner_cg, -(i64)reclaimed);
        }
        for (;;) {
            u64 mf = __atomic_load_n(&g_stat_madv_free_pages, __ATOMIC_RELAXED);
            u64 nxt = (mf >= reclaimed) ? (mf - reclaimed) : 0;
            if (__atomic_compare_exchange_n(&g_stat_madv_free_pages, &mf, nxt, false,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                break;
        }
        __atomic_fetch_add(&g_stat_madv_free_reclaimed, reclaimed, __ATOMIC_RELAXED);
    }
    return reclaimed;
}

static bool vmm_cgroup_reserve_locked(mm_struct_t *mm, u64 pages, bool *relocked_out) {
    if (relocked_out) *relocked_out = false;
    if (!mm || !mm->owner_cg || pages == 0) return true;
    cgroup_t *cg = mm->owner_cg;
    u64 bytes = pages * PAGE_SIZE;

    if (cgroup_charge_memory(cg, bytes)) {
        cgroup_charge_rss(cg, (i64)pages);
        if (cgroup_over_high(cg)) {
            psi_record_stall(PSI_KIND_MEMORY, 1000ULL, false);
            (void)vmm_mm_reap_madv_free_locked(mm, 16);
            vmm_mm_unlock(mm);
            oom_notify_pressure(YAM_PRESSURE_LOW, cg);
            vmm_mm_lock(mm);
            if (relocked_out) *relocked_out = true;
        }
        return true;
    }

    /* Phase 8 t1: swap cold anonymous pages to zram before hitting OOM, but
     * cap cgroup swap at mem_limit so a memory bomb cannot bypass its hard cap
     * indefinitely by dumping pages to zram0. */
    u64 cg_swap = __atomic_load_n(&cg->swap_pages, __ATOMIC_RELAXED);
    if (cg->mem_limit == 0 || cg_swap * PAGE_SIZE < cg->mem_limit) {
        (void)vmm_swap_out_mm_locked(mm, pages > 16ULL ? pages : 16ULL);
        if (cgroup_charge_memory(cg, bytes)) {
            cgroup_charge_rss(cg, (i64)pages);
            return true;
        }
    }

    /* Try direct MADV_FREE reap inside current mm first */
    (void)vmm_mm_reap_madv_free_locked(mm, pages > 64ULL ? pages : 64ULL);
    if (cgroup_charge_memory(cg, bytes)) {
        cgroup_charge_rss(cg, (i64)pages);
        return true;
    }

    /* Unlock mm before global reclaim / OOM killer to respect strict lockdep rank */
    vmm_mm_unlock(mm);
    (void)vmm_reclaim_madv_free(64);
    (void)reclaim_shrink(32);
    if (cgroup_charge_memory(cg, bytes)) {
        cgroup_charge_rss(cg, (i64)pages);
        vmm_mm_lock(mm);
        if (relocked_out) *relocked_out = true;
        return true;
    }

    psi_record_stall(PSI_KIND_MEMORY, 5000ULL, true);
    oom_notify_pressure(YAM_PRESSURE_CRITICAL, cg);
    (void)oom_kill_cgroup(cg);
    vmm_mm_lock(mm);
    if (relocked_out) *relocked_out = true;
    return false;
}

static void vmm_cgroup_unreserve(mm_struct_t *mm, u64 pages) {
    if (!mm || !mm->owner_cg || pages == 0) return;
    cgroup_uncharge_memory(mm->owner_cg, pages * PAGE_SIZE);
    cgroup_charge_rss(mm->owner_cg, -(i64)pages);
}

#define USER_BRK_DEFAULT 0x400000ULL
#define MMAP_LOW_BASE    0x0000100000000000ULL
#define MMAP_BASE        0x00007F0000000000ULL
#define USER_ADDR_MAX    0x00007FFFFFFFFFFFULL
#define STACK_MAX_GROW_BYTES (8ULL * 1024ULL * 1024ULL)

/* ---- 12-bit PCID allocator (0 reserved for kernel, 1..4095 for user mm) ---- */
static u64 g_pcid_bitmap[64];
static u16 g_pcid_cursor = 1;
static spinlock_t g_pcid_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_MM, "pcid_pool");

static u16 alloc_pcid(void) {
    if (!security_pcid_enabled()) return 0;
    u64 f = spin_lock_irqsave(&g_pcid_lock);
    g_pcid_bitmap[0] |= 1ULL; /* reserve PCID 0 */
    for (u32 n = 0; n < 4095; n++) {
        u16 cand = (u16)(1 + ((g_pcid_cursor - 1 + n) % 4095));
        u32 w = cand >> 6;
        u64 bit = 1ULL << (cand & 63u);
        if (!(g_pcid_bitmap[w] & bit)) {
            g_pcid_bitmap[w] |= bit;
            g_pcid_cursor = (u16)(1 + (cand % 4095));
            spin_unlock_irqrestore(&g_pcid_lock, f);
            return cand;
        }
    }
    spin_unlock_irqrestore(&g_pcid_lock, f);
    return 0; /* graceful fallback: CR3 flushes non-global TLB */
}

static void free_pcid(u16 pcid) {
    if (pcid == 0 || pcid >= 4096) return;
    u64 f = spin_lock_irqsave(&g_pcid_lock);
    g_pcid_bitmap[pcid >> 6] &= ~(1ULL << (pcid & 63u));
    spin_unlock_irqrestore(&g_pcid_lock, f);
}

/* ---- Batched synchronous TLB shootdown state ---- */
typedef struct {
    u64 start;
    u64 end;
    u16 pcid;
    u8  flush_all;
    u8  flush_global;
    volatile u64 pending_mask[4];
} tlb_shootdown_req_t;

static tlb_shootdown_req_t g_tlb_req;
static spinlock_t g_tlb_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_TLB, "tlb_shootdown");

static inline u64 page_align_up(u64 x) {
    return (x + PAGE_SIZE - 1) & ~(u64)(PAGE_SIZE - 1);
}

static inline void vmm_invpcid(u64 type, u16 pcid, u64 addr) {
    struct {
        u64 pcid;
        u64 addr;
    } __attribute__((packed)) desc = { (u64)(pcid & 0xFFFU), addr };
    __asm__ volatile ("invpcid %1, %0" :: "r"(type), "m"(desc) : "memory");
}

void vmm_flush_tlb_page(u64 virt) {
    __asm__ volatile ("invlpg (%0)" :: "r"(virt) : "memory");
}

void vmm_flush_tlb_all(void) {
    u64 cr3 = read_cr3();
    if (security_pcid_enabled()) cr3 &= ~CR3_NOFLUSH;
    write_cr3(cr3);
}

static void tlb_flush_global_local(void) {
    if (security_invpcid_enabled()) {
        vmm_invpcid(2, 0, 0);
        return;
    }
    u64 cr4 = read_cr4();
    if (cr4 & CR4_PGE) {
        write_cr4(cr4 & ~CR4_PGE);
        write_cr4(cr4);
    } else {
        vmm_flush_tlb_all();
    }
}

static void tlb_flush_local_pcid(u16 pcid, u64 start, u64 end, bool flush_all) {
    u64 cur_cr3 = read_cr3();
    bool pcide = security_pcid_enabled();
    u16 cur_pcid = pcide ? (u16)(cur_cr3 & 0xFFFU) : 0;

    if (!flush_all && end > start && ((end - start) >> PAGE_SHIFT) <= 32ULL) {
        if (cur_pcid == pcid) {
            for (u64 va = start; va < end; va += PAGE_SIZE) {
                vmm_flush_tlb_page(va);
            }
            return;
        }
        if (security_invpcid_enabled() && (!pcid || pcide)) {
            for (u64 va = start; va < end; va += PAGE_SIZE) {
                vmm_invpcid(0, pcid, va);
            }
            return;
        }
    }

    if (security_invpcid_enabled() && (!pcid || pcide)) {
        vmm_invpcid(1, pcid, 0);
        return;
    }

    if (cur_pcid == pcid) {
        write_cr3(pcide ? (cur_cr3 & ~CR3_NOFLUSH) : cur_cr3);
        return;
    }

    /* Without INVPCID, flush non-current PCID conservatively via PGE toggle */
    tlb_flush_global_local();
}

static void tlb_service_local_if_pending(void) {
    if (!percpu_is_ready()) return;
    u32 cpu = percpu_current_id();
    if (cpu >= 256) return;
    u32 word = cpu >> 6;
    u64 bit  = 1ULL << (cpu & 63u);

    u64 mask = __atomic_load_n(&g_tlb_req.pending_mask[word], __ATOMIC_ACQUIRE);
    if (!(mask & bit)) return;

    u64 rflags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(rflags) :: "memory");
    mask = __atomic_load_n(&g_tlb_req.pending_mask[word], __ATOMIC_ACQUIRE);
    if (mask & bit) {
        if (g_tlb_req.flush_global) {
            tlb_flush_global_local();
        } else {
            tlb_flush_local_pcid(g_tlb_req.pcid, g_tlb_req.start,
                                 g_tlb_req.end, g_tlb_req.flush_all != 0);
        }
        __atomic_fetch_and(&g_tlb_req.pending_mask[word], ~bit, __ATOMIC_RELEASE);
    }
    if (rflags & 0x200) __asm__ volatile ("sti" ::: "memory");
}

void vmm_service_tlb_shootdown_ipi(void) {
    tlb_service_local_if_pending();
}

void vmm_shootdown_mm_range(mm_struct_t *mm, u64 start, u64 end, bool flush_all) {
    start &= ~0xFFFULL;
    end = page_align_up(end);
    if (!flush_all && end <= start) end = start + PAGE_SIZE;

    u32 my_cpu = percpu_is_ready() ? percpu_current_id() : 0;
    if (my_cpu >= 256) my_cpu = 0;
    u32 my_word = my_cpu >> 6;
    u64 my_bit  = 1ULL << (my_cpu & 63u);

    bool is_kernel_global = (mm == NULL);
    u16 pcid = mm ? mm->pcid : 0;

    u32 ncpus = smp_sched_cpu_count();
    if (ncpus <= 1 || !apic_active() || !percpu_is_ready()) {
        if (is_kernel_global) tlb_flush_global_local();
        else tlb_flush_local_pcid(pcid, start, end, flush_all);
        return;
    }
    if (ncpus > 256) ncpus = 256;

    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    u64 target_mask[4] = {0, 0, 0, 0};
    bool has_targets = false;

    for (u32 w = 0; w < 4; w++) {
        u64 active = 0;
        if (is_kernel_global) {
            for (u32 b = 0; b < 64; b++) {
                u32 c = w * 64 + b;
                if (c < ncpus && percpu_get(c) != NULL)
                    active |= (1ULL << b);
            }
        } else {
            active = __atomic_load_n(&mm->active_cpus[w], __ATOMIC_SEQ_CST);
            if (pcid != 0) {
                u64 keep = active | ((w == my_word) ? my_bit : 0ULL);
                __atomic_fetch_and(&mm->loaded_cpus[w], keep, __ATOMIC_SEQ_CST);
                active = __atomic_load_n(&mm->active_cpus[w], __ATOMIC_SEQ_CST);
            }
        }
        if (w == my_word) active &= ~my_bit;
        target_mask[w] = active;
        if (active) has_targets = true;
    }

    if (!has_targets) {
        if (is_kernel_global) tlb_flush_global_local();
        else tlb_flush_local_pcid(pcid, start, end, flush_all);
        return;
    }

    /* Acquire TLB lock with IRQs disabled while held so sched_tick cannot nest under rank 92;
     * re-enable and service incoming TLB requests between failed trylocks to prevent deadlock. */
    percpu_preempt_inc();
    u64 irq_flags = 0;
    for (;;) {
        __asm__ volatile ("pushfq; pop %0; cli" : "=r"(irq_flags) :: "memory");
        if (spin_trylock(&g_tlb_lock)) break;
        if (irq_flags & 0x200) __asm__ volatile ("sti" ::: "memory");
        tlb_service_local_if_pending();
        __asm__ volatile ("pause");
    }

    g_tlb_req.start = start;
    g_tlb_req.end = end;
    g_tlb_req.pcid = pcid;
    g_tlb_req.flush_all = flush_all ? 1 : 0;
    g_tlb_req.flush_global = is_kernel_global ? 1 : 0;
    __atomic_thread_fence(__ATOMIC_RELEASE);

    for (u32 w = 0; w < 4; w++) {
        __atomic_store_n(&g_tlb_req.pending_mask[w], target_mask[w], __ATOMIC_RELEASE);
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    for (u32 c = 0; c < ncpus; c++) {
        if (target_mask[c >> 6] & (1ULL << (c & 63u))) {
            percpu_t *tpc = percpu_get(c);
            if (tpc) {
                apic_send_ipi(tpc->apic_id, APIC_VEC_TLB);
            } else {
                __atomic_fetch_and(&g_tlb_req.pending_mask[c >> 6], ~(1ULL << (c & 63u)),
                                   __ATOMIC_RELEASE);
            }
        }
    }

    if (is_kernel_global) tlb_flush_global_local();
    else tlb_flush_local_pcid(pcid, start, end, flush_all);

    for (;;) {
        bool any = false;
        for (u32 w = 0; w < 4; w++) {
            if (__atomic_load_n(&g_tlb_req.pending_mask[w], __ATOMIC_ACQUIRE) != 0) {
                any = true;
                break;
            }
        }
        if (!any) break;
        __asm__ volatile ("pause");
    }

    spin_unlock(&g_tlb_lock);
    if (irq_flags & 0x200) __asm__ volatile ("sti" ::: "memory");
    percpu_preempt_dec();
}

void vmm_shootdown_mm_page(mm_struct_t *mm, u64 virt) {
    u64 page = virt & ~0xFFFULL;
    vmm_shootdown_mm_range(mm, page, page + PAGE_SIZE, false);
}

void vmm_shootdown_mm_all(mm_struct_t *mm) {
    vmm_shootdown_mm_range(mm, 0, 0, true);
}

void vmm_shootdown_page(u64 virt) {
    task_t *cur = sched_current();
    mm_struct_t *mm = (cur && cur->mm && cur->mm->pml4 == vmm_get_kernel_pml4()) ? NULL : NULL;
    if (cur && cur->mm && virt <= USER_ADDR_MAX) {
        mm = cur->mm;
    }
    u64 page = virt & ~0xFFFULL;
    vmm_shootdown_mm_range(mm, page, page + PAGE_SIZE, false);
}

void vmm_shootdown_all(void) {
    vmm_shootdown_mm_range(NULL, 0, 0, true);
}

/* ---- Helpers ---- */
void *vmm_phys_to_virt(u64 phys) { return (void *)(phys + g_hhdm_offset); }
u64 vmm_virt_hhdm_to_phys(void *virt) { return (u64)virt - g_hhdm_offset; }

static inline u64 pml4_index(u64 virt) { return (virt >> 39) & 0x1FF; }
static inline u64 pdpt_index(u64 virt) { return (virt >> 30) & 0x1FF; }
static inline u64 pd_index(u64 virt)   { return (virt >> 21) & 0x1FF; }
static inline u64 pt_index(u64 virt)   { return (virt >> 12) & 0x1FF; }

static u64 *alloc_page_table_mm(mm_struct_t *mm) {
    if (mm && mm->owner_cg) {
        if (!cgroup_charge_memory(mm->owner_cg, PAGE_SIZE)) {
            return NULL;
        }
    }
    u64 phys = pmm_alloc_page();
    if (!phys) {
        if (mm && mm->owner_cg) cgroup_uncharge_memory(mm->owner_cg, PAGE_SIZE);
        return NULL;
    }
    if (heap_phys_contains(phys)) {
        kprintf_color(0xFFFF3333,
                      "[VMM] ALERT: page table at phys 0x%lx is INSIDE the heap\n",
                      (unsigned long)phys);
    }
    if (mm) __atomic_fetch_add(&mm->pt_pages, 1, __ATOMIC_RELAXED);
    u64 *virt = (u64 *)vmm_phys_to_virt(phys);
    memset(virt, 0, PAGE_SIZE);
    return virt;
}

static u64 *get_or_create_table_mm(mm_struct_t *mm, u64 *table, u64 index, u64 flags) {
    if (table[index] & VMM_FLAG_PRESENT) {
        if (table[index] & (1ULL << 7)) return NULL;
        u64 phys = table[index] & 0x000FFFFFFFFFF000ULL;
        return (u64 *)vmm_phys_to_virt(phys);
    }
    u64 *new_table = alloc_page_table_mm(mm);
    if (!new_table) return NULL;
    u64 phys = vmm_virt_hhdm_to_phys(new_table);
    table[index] = phys | VMM_FLAG_PRESENT | VMM_FLAG_WRITE | flags;
    return new_table;
}

static u64 *get_or_create_table(u64 *table, u64 index, u64 flags) {
    return get_or_create_table_mm(NULL, table, index, flags);
}

#define KSTACK_VA_CACHE_MAX 256u
#define KSTACK_STD_SIZE     (16u * 1024u)
static u64 g_kstack_va_cache[KSTACK_VA_CACHE_MAX];
static u32 g_kstack_va_cache_cnt = 0;

void *vmm_alloc_kernel_stack(usize usable_size) {
    if (usable_size == 0) return NULL;
    usable_size = (usable_size + PAGE_SIZE - 1) & ~(usize)(PAGE_SIZE - 1);

    u64 total = usable_size + 2 * PAGE_SIZE;
    u64 base = 0;
    u64 usable = 0;
    u64 *pml4 = vmm_get_kernel_pml4();

    percpu_preempt_inc();
    while (!spin_trylock(&g_kernel_vmm_lock)) {
        tlb_service_local_if_pending();
        __asm__ volatile ("pause");
    }
    if (usable_size == KSTACK_STD_SIZE && g_kstack_va_cache_cnt > 0) {
        usable = g_kstack_va_cache[--g_kstack_va_cache_cnt];
        base = usable - PAGE_SIZE;
    } else {
        base = __atomic_fetch_add(&g_next_kernel_stack, total, __ATOMIC_RELAXED);
        usable = base + PAGE_SIZE;
    }
    for (u64 off = 0; off < usable_size; off += PAGE_SIZE) {
        u64 phys = pmm_alloc_page();
        if (!phys) {
            spin_unlock(&g_kernel_vmm_lock);
            percpu_preempt_dec();
            vmm_free_kernel_stack((void *)usable, usable_size);
            return NULL;
        }
        if (!vmm_map_page_noshot(pml4, usable + off, phys,
                                 VMM_FLAG_WRITE | VMM_FLAG_NX)) {
            pmm_free_page(phys);
            spin_unlock(&g_kernel_vmm_lock);
            percpu_preempt_dec();
            vmm_free_kernel_stack((void *)usable, usable_size);
            return NULL;
        }
    }
    spin_unlock(&g_kernel_vmm_lock);
    percpu_preempt_dec();

    static u32 kstack_log_count = 0;
    if (__atomic_fetch_add(&kstack_log_count, 1, __ATOMIC_RELAXED) < 24) {
        kprintf("[VMM] guarded kernel stack usable=0x%lx size=%lu guard_lo=0x%lx guard_hi=0x%lx\n",
                usable, usable_size, base, usable + usable_size);
    }
    return (void *)usable;
}

void vmm_free_kernel_stack(void *stack, usize usable_size) {
    if (!stack || usable_size == 0) return;
    usable_size = (usable_size + PAGE_SIZE - 1) & ~(usize)(PAGE_SIZE - 1);

    u64 usable = (u64)stack;
    u64 *pml4 = vmm_get_kernel_pml4();
    u64 freed[16];

    for (u64 base_off = 0; base_off < usable_size; ) {
        u32 n = 0;
        u64 chunk_start = usable + base_off;

        percpu_preempt_inc();
        while (!spin_trylock(&g_kernel_vmm_lock)) {
            tlb_service_local_if_pending();
            __asm__ volatile ("pause");
        }
        while (n < 16 && base_off < usable_size) {
            u64 va = usable + base_off;
            u64 phys = vmm_virt_to_phys(pml4, va);
            if (phys) {
                vmm_unmap_page_noshot(pml4, va);
                freed[n++] = phys & ~0xFFFULL;
            }
            base_off += PAGE_SIZE;
        }
        spin_unlock(&g_kernel_vmm_lock);
        percpu_preempt_dec();

        if (n > 0) {
            vmm_shootdown_mm_range(NULL, chunk_start, usable + base_off, false);
            for (u32 i = 0; i < n; i++) {
                pmm_free_page(freed[i]);
            }
        }
    }

    if (usable_size == KSTACK_STD_SIZE) {
        percpu_preempt_inc();
        while (!spin_trylock(&g_kernel_vmm_lock)) {
            tlb_service_local_if_pending();
            __asm__ volatile ("pause");
        }
        if (g_kstack_va_cache_cnt < KSTACK_VA_CACHE_MAX) {
            g_kstack_va_cache[g_kstack_va_cache_cnt++] = usable;
        }
        spin_unlock(&g_kernel_vmm_lock);
        percpu_preempt_dec();
    }
}

/* ---- Public API ---- */
static u64 vmm_boot_entropy64(u64 seed) {
    u32 eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile ("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx));
    if (ecx & (1u << 30)) {
        u64 r = 0;
        unsigned char ok = 0;
        __asm__ volatile ("rdrand %0; setc %1" : "=r"(r), "=qm"(ok) : : "cc");
        if (ok) return r ^ seed;
    }
    u32 lo = 0, hi = 0;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    u64 x = (((u64)hi << 32) | lo) ^ seed ^ 0x9E3779B97F4A7C15ULL;
    x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27; x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static u64 g_iomap_next = 0xFFFFF00000000000ULL;

u64 vmm_kaslr_slide(void) { return g_kaslr_slide; }
u64 vmm_get_kstack_base(void) { return g_kstack_init_base; }
u64 vmm_get_iomap_base(void) { return g_iomap_init_base; }

void vmm_init(u64 hhdm_offset) {
    g_hhdm_offset = hhdm_offset;
    u64 pml4_phys;
    __asm__ volatile("mov %%cr3, %0" : "=r"(pml4_phys));
    g_kernel_pml4 =
        (u64 *)vmm_phys_to_virt(pml4_phys & 0x000FFFFFFFFFF000ULL);

    g_kaslr_slide = (vmm_boot_entropy64(hhdm_offset) & 0xFFFFFFFULL) & ~0xFFFULL;
    if (g_kaslr_slide == 0) g_kaslr_slide = 0x1000ULL;
    u64 ks_off = (g_kaslr_slide & 0x3FFFULL) << 12;
    u64 io_off = ((g_kaslr_slide >> 14) & 0x3FFFULL) << 12;
    g_kstack_init_base  = 0xFFFFE10000000000ULL + ks_off;
    g_next_kernel_stack = g_kstack_init_base;
    g_iomap_init_base   = 0xFFFFF00000000000ULL + io_off;
    g_iomap_next        = g_iomap_init_base;

    kprintf_color(0xFF00FF88,
                  "[VMM] Initialized: HHDM=0x%lx pcid=%s KASLR slide=0x%lx kstack=0x%lx iomap=0x%lx\n",
                  hhdm_offset, security_pcid_enabled() ? "enabled" : "off",
                  g_kaslr_slide, g_kstack_init_base, g_iomap_init_base);
}

static u64 vmm_ensure_zero_page(void);
static u64 vmm_ensure_sigtramp(void);

void vmm_prealloc_kernel_pdpts(void) {
    u64 *kpml4 = vmm_get_kernel_pml4();
    if (!kpml4) return;
    /* Pre-populate PDPTs for kernel stacks (PML4[450]) and vmalloc (PML4[452..467])
     * so all user mm_structs cloned later share identical top-half slots. */
    (void)get_or_create_table(kpml4, 450, 0);
    for (u64 idx = 452; idx <= 467; idx++) {
        (void)get_or_create_table(kpml4, idx, 0);
    }
    (void)vmm_ensure_zero_page();
    (void)vmm_ensure_sigtramp();
}

static u64 vmm_ensure_zero_page(void) {
    u64 phys = __atomic_load_n(&g_zero_page_phys, __ATOMIC_ACQUIRE);
    if (phys) return phys;

    percpu_preempt_inc();
    while (!spin_trylock(&g_kernel_vmm_lock)) {
        tlb_service_local_if_pending();
        __asm__ volatile ("pause");
    }
    phys = g_zero_page_phys;
    if (!phys) {
        phys = pmm_alloc_page();
        if (phys) {
            memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
            pmm_page_set_flags(phys, PAGE_FLAG_RESERVED);
            __atomic_store_n(&g_zero_page_phys, phys, __ATOMIC_RELEASE);
        }
    }
    spin_unlock(&g_kernel_vmm_lock);
    percpu_preempt_dec();
    return phys;
}

static u64 vmm_ensure_sigtramp(void) {
    u64 phys = __atomic_load_n(&g_sigtramp_phys, __ATOMIC_ACQUIRE);
    if (phys) return phys;

    percpu_preempt_inc();
    while (!spin_trylock(&g_kernel_vmm_lock)) {
        tlb_service_local_if_pending();
        __asm__ volatile ("pause");
    }
    phys = g_sigtramp_phys;
    if (!phys) {
        phys = pmm_alloc_page();
        if (phys) {
            u8 *tramp = (u8 *)vmm_phys_to_virt(phys);
            memset(tramp, 0xCC, PAGE_SIZE);
            /* mov eax, 91 (SYS_SIGRETURN); syscall; ud2 */
            tramp[0] = 0xB8;
            tramp[1] = 91;
            tramp[2] = 0;
            tramp[3] = 0;
            tramp[4] = 0;
            tramp[5] = 0x0F;
            tramp[6] = 0x05;
            tramp[7] = 0x0F;
            tramp[8] = 0x0B;
            __atomic_store_n(&g_sigtramp_phys, phys, __ATOMIC_RELEASE);
        }
    }
    spin_unlock(&g_kernel_vmm_lock);
    percpu_preempt_dec();
    return phys;
}

static bool vmm_map_page_noshot_mm(mm_struct_t *mm, u64 *pml4, u64 virt, u64 phys, u64 flags) {
    /* Strict W^X invariant for Ring-3 page tables: never map writable + executable simultaneously */
    if ((flags & VMM_FLAG_USER) && (flags & VMM_FLAG_WRITE) && !(flags & VMM_FLAG_NX)) {
        flags |= VMM_FLAG_NX;
    }
    u64 *pdpt = get_or_create_table_mm(mm, pml4, pml4_index(virt), flags & VMM_FLAG_USER);
    if (!pdpt) return false;
    u64 *pd = get_or_create_table_mm(mm, pdpt, pdpt_index(virt), flags & VMM_FLAG_USER);
    if (!pd) return false;
    u64 *pt = get_or_create_table_mm(mm, pd, pd_index(virt), flags & VMM_FLAG_USER);
    if (!pt) return false;
    pt[pt_index(virt)] = (phys & 0x000FFFFFFFFFF000ULL) | flags | VMM_FLAG_PRESENT;
    return true;
}

bool vmm_map_page_noshot(u64 *pml4, u64 virt, u64 phys, u64 flags) {
    return vmm_map_page_noshot_mm(NULL, pml4, virt, phys, flags);
}

static bool vmm_map_huge_page_noshot_mm(mm_struct_t *mm, u64 *pml4, u64 virt, u64 phys, u64 flags) {
    if ((virt & (HUGE_PAGE_SIZE - 1)) || (phys & (HUGE_PAGE_SIZE - 1))) return false;
    u64 *pdpt = get_or_create_table_mm(mm, pml4, pml4_index(virt), flags & VMM_FLAG_USER);
    if (!pdpt) return false;
    u64 *pd = get_or_create_table_mm(mm, pdpt, pdpt_index(virt), flags & VMM_FLAG_USER);
    if (!pd) return false;
    pd[pd_index(virt)] = (phys & 0x000FFFFFFFE00000ULL) | flags | VMM_FLAG_PRESENT | VMM_FLAG_HUGE;
    return true;
}

bool vmm_map_page(u64 *pml4, u64 virt, u64 phys, u64 flags) {
    if (!vmm_map_page_noshot(pml4, virt, phys, flags)) return false;
    if (pml4 == vmm_get_kernel_pml4()) {
        vmm_shootdown_mm_page(NULL, virt);
    } else {
        task_t *cur = sched_current();
        if (cur && cur->mm && cur->mm->pml4 == pml4) {
            vmm_shootdown_mm_page(cur->mm, virt);
        } else {
            vmm_flush_tlb_page(virt);
        }
    }
    return true;
}

bool vmm_map_huge_page(u64 *pml4, u64 virt, u64 phys, u64 flags) {
    if ((virt & (HUGE_PAGE_SIZE - 1)) || (phys & (HUGE_PAGE_SIZE - 1))) return false;
    u64 *pdpt = get_or_create_table(pml4, pml4_index(virt), flags & VMM_FLAG_USER);
    if (!pdpt) return false;
    u64 *pd = get_or_create_table(pdpt, pdpt_index(virt), flags & VMM_FLAG_USER);
    if (!pd) return false;
    pd[pd_index(virt)] = (phys & 0x000FFFFFFFE00000ULL) | flags | VMM_FLAG_PRESENT | VMM_FLAG_HUGE;
    if (pml4 == vmm_get_kernel_pml4()) vmm_shootdown_mm_page(NULL, virt);
    else vmm_flush_tlb_page(virt);
    return true;
}

volatile void *vmm_iomap(u64 phys, usize bytes) {
    if (phys == 0 || bytes == 0) return NULL;
    u64 off = phys & (PAGE_SIZE - 1);
    u64 pbase = phys & ~(u64)(PAGE_SIZE - 1);
    usize mapped = (bytes + off + PAGE_SIZE - 1) & ~(usize)(PAGE_SIZE - 1);
    u64 vbase = __atomic_fetch_add(&g_iomap_next, (u64)mapped, __ATOMIC_RELAXED);
    if (vbase + mapped >= 0xFFFFF80000000000ULL) return NULL;
    u64 *pml4 = vmm_get_kernel_pml4();
    for (usize i = 0; i < mapped; i += PAGE_SIZE) {
        if (!vmm_map_page_noshot(pml4, vbase + i, pbase + i,
                                 VMM_FLAG_PRESENT | VMM_FLAG_WRITE | VMM_FLAG_NX | VMM_FLAG_NOCACHE)) {
            return NULL;
        }
    }
    vmm_shootdown_mm_range(NULL, vbase, vbase + mapped, mapped > 64 * PAGE_SIZE);
    return (volatile void *)(vbase + off);
}

void vmm_unmap_page_noshot(u64 *pml4, u64 virt) {
    if (!pml4 || !(pml4[pml4_index(virt)] & VMM_FLAG_PRESENT)) return;
    u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[pml4_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pdpt[pdpt_index(virt)] & VMM_FLAG_PRESENT)) return;
    u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[pdpt_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pd[pd_index(virt)] & VMM_FLAG_PRESENT)) return;
    u64 *pt = (u64 *)vmm_phys_to_virt(pd[pd_index(virt)] & 0x000FFFFFFFFFF000ULL);
    pt[pt_index(virt)] = 0;
}

void vmm_unmap_page(u64 *pml4, u64 virt) {
    vmm_unmap_page_noshot(pml4, virt);
    if (pml4 == vmm_get_kernel_pml4()) {
        vmm_shootdown_mm_page(NULL, virt);
    } else {
        task_t *cur = sched_current();
        if (cur && cur->mm && cur->mm->pml4 == pml4) {
            vmm_shootdown_mm_page(cur->mm, virt);
        } else {
            vmm_flush_tlb_page(virt);
        }
    }
}

u64 vmm_virt_to_phys(u64 *pml4, u64 virt) {
    if (!pml4) return 0;
    if (!(pml4[pml4_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[pml4_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pdpt[pdpt_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    if (pdpt[pdpt_index(virt)] & VMM_FLAG_HUGE) {
        return (pdpt[pdpt_index(virt)] & 0x000FFFFFC0000000ULL) | (virt & 0x3FFFFFFFULL);
    }
    u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[pdpt_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pd[pd_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    if (pd[pd_index(virt)] & VMM_FLAG_HUGE) {
        return (pd[pd_index(virt)] & 0x000FFFFFFFE00000ULL) | (virt & (HUGE_PAGE_SIZE - 1));
    }
    u64 *pt = (u64 *)vmm_phys_to_virt(pd[pd_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pt[pt_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    return (pt[pt_index(virt)] & 0x000FFFFFFFFFF000ULL) | (virt & 0xFFF);
}

u64 vmm_get_pte_flags(u64 *pml4, u64 virt) {
    if (!pml4 || !(pml4[pml4_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[pml4_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pdpt[pdpt_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[pdpt_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pd[pd_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    if (pd[pd_index(virt)] & VMM_FLAG_HUGE) return pd[pd_index(virt)] & 0xFFF0000000000FFFULL;
    u64 *pt = (u64 *)vmm_phys_to_virt(pd[pd_index(virt)] & 0x000FFFFFFFFFF000ULL);
    return pt[pt_index(virt)] & 0xFFF0000000000FFFULL;
}

static bool vmm_update_flags_noshot(u64 *pml4, u64 virt, u64 new_flags) {
    if (!pml4 || !(pml4[pml4_index(virt)] & VMM_FLAG_PRESENT)) return false;
    u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[pml4_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pdpt[pdpt_index(virt)] & VMM_FLAG_PRESENT)) return false;
    u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[pdpt_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pd[pd_index(virt)] & VMM_FLAG_PRESENT)) return false;
    if (pd[pd_index(virt)] & VMM_FLAG_HUGE) {
        u64 phys = pd[pd_index(virt)] & 0x000FFFFFFFE00000ULL;
        pd[pd_index(virt)] = phys | new_flags | VMM_FLAG_PRESENT | VMM_FLAG_HUGE;
        return true;
    }
    u64 *pt = (u64 *)vmm_phys_to_virt(pd[pd_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pt[pt_index(virt)] & VMM_FLAG_PRESENT)) return false;
    u64 phys = pt[pt_index(virt)] & 0x000FFFFFFFFFF000ULL;
    pt[pt_index(virt)] = phys | new_flags | VMM_FLAG_PRESENT;
    return true;
}

bool vmm_update_flags(u64 *pml4, u64 virt, u64 new_flags) {
    if (!vmm_update_flags_noshot(pml4, virt, new_flags)) return false;
    if (pml4 == vmm_get_kernel_pml4()) {
        vmm_shootdown_mm_page(NULL, virt);
    } else {
        task_t *cur = sched_current();
        if (cur && cur->mm && cur->mm->pml4 == pml4) {
            vmm_shootdown_mm_page(cur->mm, virt);
        } else {
            vmm_flush_tlb_page(virt);
        }
    }
    return true;
}

/* ---- Phase 8 t1: swap PTE access + anonymous page swap-out ---- */

static u64 vmm_pte_read(u64 *pml4, u64 virt) {
    if (!pml4 || !(pml4[pml4_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[pml4_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pdpt[pdpt_index(virt)] & VMM_FLAG_PRESENT)) return 0;
    u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[pdpt_index(virt)] & 0x000FFFFFFFFFF000ULL);
    if (!(pd[pd_index(virt)] & VMM_FLAG_PRESENT) || (pd[pd_index(virt)] & VMM_FLAG_HUGE)) return 0;
    u64 *pt = (u64 *)vmm_phys_to_virt(pd[pd_index(virt)] & 0x000FFFFFFFFFF000ULL);
    return pt[pt_index(virt)];
}


/* Move up to budget_pages anonymous user pages of mm to swap. The caller holds
 * mm->lock; the PTE is replaced with a non-present swap entry before the
 * physical frame is released, and a TLB shootdown orders remote CPUs. */
static u64 vmm_swap_out_mm_locked(mm_struct_t *mm, u64 budget_pages) {
    if (!mm || !mm->pml4 || budget_pages == 0 || !swap_has_backend()) return 0;
    u64 *pml4 = mm->pml4;
    u64 swapped = 0;

    for (u64 i4 = 0; i4 < 256 && swapped < budget_pages; i4++) {
        if (!(pml4[i4] & VMM_FLAG_PRESENT)) continue;
        u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[i4] & 0x000FFFFFFFFFF000ULL);
        for (u64 i3 = 0; i3 < 512 && swapped < budget_pages; i3++) {
            if (!(pdpt[i3] & VMM_FLAG_PRESENT)) continue;
            u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[i3] & 0x000FFFFFFFFFF000ULL);
            for (u64 i2 = 0; i2 < 512 && swapped < budget_pages; i2++) {
                if (!(pd[i2] & VMM_FLAG_PRESENT) || (pd[i2] & VMM_FLAG_HUGE)) continue;
                u64 *pt = (u64 *)vmm_phys_to_virt(pd[i2] & 0x000FFFFFFFFFF000ULL);
                for (u64 i1 = 0; i1 < 512 && swapped < budget_pages; i1++) {
                    u64 pte = pt[i1];
                    if (!(pte & VMM_FLAG_PRESENT) || !(pte & VMM_FLAG_USER)) continue;
                    if (pte & VMM_FLAG_DONT_FREE) continue;
                    u64 va = (i4 << 39) | (i3 << 30) | (i2 << 21) | (i1 << 12);
                    const vma_t *v = find_vma_locked(mm, va);
                    if (!v || v->mapping || (v->flags & VMA_FLAG_SHARED)) continue;
                    if (v->prot == PROT_NONE) continue;
                    u64 phys = pte & 0x000FFFFFFFFFF000ULL;
                    if (!phys || pmm_page_refcount(phys) != 1u) continue;
                    if (pmm_page_has_flag(phys, PAGE_FLAG_LOCKED)) continue;
                    u64 spe = swap_store_page(vmm_phys_to_virt(phys));
                    if (!vmm_pte_is_swap(spe)) continue;
                    pt[i1] = spe;
                    vmm_shootdown_mm_page(mm, va);
                    pmm_page_unref(phys);
                    vmm_account_rss_delta(mm, -1);
                    if (mm->owner_cg) {
                        cgroup_uncharge_memory(mm->owner_cg, PAGE_SIZE);
                        cgroup_charge_rss(mm->owner_cg, -1);
                        __atomic_fetch_add(&mm->owner_cg->swap_pages, 1, __ATOMIC_RELAXED);
                    }
                    __atomic_fetch_add(&g_stat_swap_out_pages, 1, __ATOMIC_RELAXED);
                    swapped++;
                }
            }
        }
    }
    return swapped;
}

u64 *vmm_get_kernel_pml4(void) {
    if (g_kernel_pml4) return g_kernel_pml4;
    u64 pml4_phys;
    __asm__ volatile("mov %%cr3, %0" : "=r"(pml4_phys));
    return (u64 *)vmm_phys_to_virt(pml4_phys & 0x000FFFFFFFFFF000ULL);
}

static u64 *vmm_create_user_pml4_internal(mm_struct_t *mm, bool map_sigtramp) {
    u64 *new_pml4 = alloc_page_table_mm(mm);
    if (!new_pml4) return NULL;
    u64 *kernel_pml4 = vmm_get_kernel_pml4();
    for (int i = 256; i < 512; i++) new_pml4[i] = kernel_pml4[i];
    if (map_sigtramp) {
        u64 tramp_phys = vmm_ensure_sigtramp();
        if (tramp_phys) {
            vmm_map_page_noshot_mm(mm, new_pml4, VMM_SIGTRAMP_VADDR, tramp_phys,
                                   VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_DONT_FREE);
        }
    }
    return new_pml4;
}

static u64 *vmm_create_user_pml4_mm(mm_struct_t *mm) {
    return vmm_create_user_pml4_internal(mm, true);
}

u64 *vmm_create_user_pml4(void) {
    return vmm_create_user_pml4_mm(NULL);
}

static void release_user_mapping(u64 entry, bool huge) {
    if (!(entry & VMM_FLAG_PRESENT)) {
        if (vmm_pte_is_swap(entry)) swap_pte_put(entry);
        return;
    }
    if (entry & VMM_FLAG_DONT_FREE) return;

    u64 phys = entry & (huge ? 0x000FFFFFFFE00000ULL : 0x000FFFFFFFFFF000ULL);
    if (!phys) return;
    pmm_page_unref(phys);
}

static void free_pt(u64 *pt) {
    for (int i = 0; i < 512; i++) {
        release_user_mapping(pt[i], false);
    }
}

static void free_pd(u64 *pd) {
    for (int i = 0; i < 512; i++) {
        if (!(pd[i] & VMM_FLAG_PRESENT)) continue;
        u64 phys = pd[i] & 0x000FFFFFFFFFF000ULL;
        if (pd[i] & VMM_FLAG_HUGE) {
            release_user_mapping(pd[i], true);
            continue;
        }
        u64 *pt = (u64 *)vmm_phys_to_virt(phys);
        free_pt(pt);
        pmm_free_page(phys);
    }
}

static void free_pdpt(u64 *pdpt) {
    for (int i = 0; i < 512; i++) {
        if (!(pdpt[i] & VMM_FLAG_PRESENT)) continue;
        u64 phys = pdpt[i] & 0x000FFFFFFFFFF000ULL;
        u64 *pd = (u64 *)vmm_phys_to_virt(phys);
        free_pd(pd);
        pmm_free_page(phys);
    }
}

void vmm_destroy_user_pml4(u64 *pml4) {
    if (!pml4) return;
    for (int i = 0; i < 256; i++) {
        if (!(pml4[i] & VMM_FLAG_PRESENT)) continue;
        u64 phys = pml4[i] & 0x000FFFFFFFFFF000ULL;
        u64 *pdpt = (u64 *)vmm_phys_to_virt(phys);
        free_pdpt(pdpt);
        pmm_free_page(phys);
    }
    pmm_free_page(vmm_virt_hhdm_to_phys(pml4));
}

/* ---- mm_struct lifecycle & locking ---- */

void vmm_mm_lock(mm_struct_t *mm) {
    if (!mm) return;
    percpu_preempt_inc();
    while (!spin_trylock(&mm->lock)) {
        tlb_service_local_if_pending();
        __asm__ volatile ("pause");
    }
}

void vmm_mm_unlock(mm_struct_t *mm) {
    if (!mm) return;
    spin_unlock(&mm->lock);
    percpu_preempt_dec();
}

void vmm_destroy_vma_list(vma_t **head) {
    if (!head) return;
    vma_t *v = *head;
    while (v) {
        vma_t *next = v->next;
        if (v->file) vfs_file_release(v->file);
        if (v->mapping) pagecache_put_as(v->mapping);
        kfree(v);
        v = next;
    }
    *head = NULL;
}

static bool clone_vma_list(vma_t **dst_head, const vma_t *src_head, u32 *vma_count_out) {
    *dst_head = NULL;
    vma_t **tail = dst_head;
    u32 cnt = 0;
    for (const vma_t *v = src_head; v; v = v->next) {
        vma_t *copy = (vma_t *)kmalloc(sizeof(*copy));
        if (!copy) {
            vmm_destroy_vma_list(dst_head);
            return false;
        }
        memcpy(copy, v, sizeof(*copy));
        if (copy->file) vfs_file_retain(copy->file);
        if (copy->mapping) pagecache_get_as(copy->mapping);
        copy->next = NULL;
        *tail = copy;
        tail = &copy->next;
        cnt++;
    }
    if (vma_count_out) *vma_count_out = cnt;
    return true;
}

static mm_struct_t *vmm_mm_create_internal(bool map_sigtramp) {
    mm_struct_t *mm = (mm_struct_t *)kmalloc(sizeof(mm_struct_t));
    if (!mm) return NULL;
    memset(mm, 0, sizeof(*mm));

    task_t *cur = sched_current();
    mm->owner_cg = cur ? cur->cgroup : NULL;
    mm->pml4 = vmm_create_user_pml4_internal(mm, map_sigtramp);
    if (!mm->pml4) {
        if (mm->owner_cg && mm->pt_pages > 0) {
            cgroup_uncharge_memory(mm->owner_cg, mm->pt_pages * PAGE_SIZE);
        }
        kfree(mm);
        return NULL;
    }
    mm->pml4_phys = vmm_virt_hhdm_to_phys(mm->pml4);
    mm->brk_start = USER_BRK_DEFAULT;
    mm->brk_current = USER_BRK_DEFAULT;
    mm->mmap_next = MMAP_BASE;
    for (int i = 0; i < 4; i++) {
        mm->rlimit_cur[i] = 0;
        mm->rlimit_max[i] = ~0ULL;
    }
    mm->mm_users = 1;
    mm->mm_count = 1;
    mm->pcid = alloc_pcid();
    spin_init_ranked(&mm->lock, LOCK_RANK_MM, "mm_struct");
    u64 lf = spin_lock_irqsave(&g_mm_list_lock);
    mm->list_next = g_mm_list;
    g_mm_list = mm;
    spin_unlock_irqrestore(&g_mm_list_lock, lf);
    return mm;
}

mm_struct_t *vmm_mm_create(void) {
    return vmm_mm_create_internal(true);
}

mm_struct_t *vmm_mm_get(mm_struct_t *mm) {
    if (!mm) return NULL;
    __atomic_fetch_add(&mm->mm_users, 1, __ATOMIC_RELAXED);
    return mm;
}

void vmm_mm_put(mm_struct_t *mm) {
    if (!mm) return;
    if (__atomic_sub_fetch(&mm->mm_users, 1, __ATOMIC_ACQ_REL) != 0) {
        return;
    }
    /* Remove from global reclaim list before tearing down page tables */
    u64 lf = spin_lock_irqsave(&g_mm_list_lock);
    mm_struct_t **pp = &g_mm_list;
    while (*pp) {
        if (*pp == mm) {
            *pp = mm->list_next;
            mm->list_next = NULL;
            break;
        }
        pp = &(*pp)->list_next;
    }
    spin_unlock_irqrestore(&g_mm_list_lock, lf);

    vmm_mm_lock(mm);
    (void)vmm_mm_reap_madv_free_locked(mm, ~0ULL);
    vmm_mm_unlock(mm);

    if (mm->pcid != 0) {
        vmm_shootdown_mm_all(mm);
    }
    bool had_vmas = (mm->vma_head != NULL);
    vmm_destroy_vma_list(&mm->vma_head);
    mm->vma_count = 0;
    if (mm->rss_pages > 0 && mm->owner_cg) {
        cgroup_uncharge_memory(mm->owner_cg, mm->rss_pages * PAGE_SIZE);
        cgroup_charge_rss(mm->owner_cg, -(i64)mm->rss_pages);
        mm->rss_pages = 0;
    }
    if (mm->pml4) {
        vmm_destroy_user_pml4(mm->pml4);
        mm->pml4 = NULL;
    }
    if (mm->owner_cg && mm->pt_pages > 0) {
        cgroup_uncharge_memory(mm->owner_cg, mm->pt_pages * PAGE_SIZE);
        mm->pt_pages = 0;
    }
    if (mm->pcid) {
        free_pcid(mm->pcid);
        mm->pcid = 0;
    }
    sched_record_mm_destroy(had_vmas);
    if (__atomic_sub_fetch(&mm->mm_count, 1, __ATOMIC_ACQ_REL) == 0) {
        kfree(mm);
    }
}

/* ---- CoW: Fork address space ---- */
static bool fork_pml4_locked_mm(mm_struct_t *dst_mm, u64 *src_pml4, u64 *new_pml4) {
    for (int i = 0; i < 256; i++) {
        if (!(src_pml4[i] & VMM_FLAG_PRESENT)) continue;
        u64 *src_pdpt = (u64 *)vmm_phys_to_virt(src_pml4[i] & 0x000FFFFFFFFFF000ULL);
        u64 *dst_pdpt = alloc_page_table_mm(dst_mm);
        if (!dst_pdpt) return false;
        new_pml4[i] = vmm_virt_hhdm_to_phys(dst_pdpt) | (src_pml4[i] & 0xFFF);

        for (int j = 0; j < 512; j++) {
            if (!(src_pdpt[j] & VMM_FLAG_PRESENT)) continue;
            u64 *src_pd = (u64 *)vmm_phys_to_virt(src_pdpt[j] & 0x000FFFFFFFFFF000ULL);
            u64 *dst_pd = alloc_page_table_mm(dst_mm);
            if (!dst_pd) return false;
            dst_pdpt[j] = vmm_virt_hhdm_to_phys(dst_pd) | (src_pdpt[j] & 0xFFF);

            for (int k = 0; k < 512; k++) {
                if (!(src_pd[k] & VMM_FLAG_PRESENT)) continue;
                if (src_pd[k] & VMM_FLAG_HUGE) {
                    u64 phys = src_pd[k] & 0x000FFFFFFFE00000ULL;
                    u64 flags = src_pd[k] & 0xFFF0000000000FFFULL;
                    if (!(flags & VMM_FLAG_DONT_FREE)) {
                        flags &= ~VMM_FLAG_WRITE;
                        flags |= VMM_FLAG_COW;
                        src_pd[k] = phys | flags | VMM_FLAG_HUGE;
                        pmm_page_ref(phys);
                    }
                    dst_pd[k] = phys | flags | VMM_FLAG_HUGE;
                    continue;
                }
                u64 *src_pt = (u64 *)vmm_phys_to_virt(src_pd[k] & 0x000FFFFFFFFFF000ULL);
                u64 *dst_pt = alloc_page_table_mm(dst_mm);
                if (!dst_pt) return false;
                dst_pd[k] = vmm_virt_hhdm_to_phys(dst_pt) | (src_pd[k] & 0xFFF);

                for (int l = 0; l < 512; l++) {
                    if (!(src_pt[l] & VMM_FLAG_PRESENT)) {
                        if (vmm_pte_is_swap(src_pt[l])) {
                            swap_pte_get(src_pt[l]);
                            dst_pt[l] = src_pt[l];
                        }
                        continue;
                    }
                    u64 phys = src_pt[l] & 0x000FFFFFFFFFF000ULL;
                    u64 flags = src_pt[l] & 0xFFF0000000000FFFULL;
                    if (!(flags & VMM_FLAG_DONT_FREE)) {
                        flags &= ~VMM_FLAG_WRITE;
                        flags |= VMM_FLAG_COW;
                        src_pt[l] = phys | flags;
                        pmm_page_ref(phys);
                    }
                    dst_pt[l] = phys | flags;
                }
            }
        }
    }
    return true;
}

static bool fork_pml4_locked(u64 *src_pml4, u64 *new_pml4) {
    return fork_pml4_locked_mm(NULL, src_pml4, new_pml4);
}

u64 *vmm_fork_address_space(u64 *src_pml4) {
    u64 *new_pml4 = vmm_create_user_pml4_internal(NULL, false);
    if (!new_pml4) return NULL;
    if (!fork_pml4_locked(src_pml4, new_pml4)) {
        vmm_destroy_user_pml4(new_pml4);
        return NULL;
    }
    if (vmm_virt_to_phys(new_pml4, VMM_SIGTRAMP_VADDR) == 0) {
        u64 tramp_phys = vmm_ensure_sigtramp();
        if (tramp_phys) {
            vmm_map_page_noshot_mm(NULL, new_pml4, VMM_SIGTRAMP_VADDR, tramp_phys,
                                   VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_DONT_FREE);
        }
    }
    vmm_shootdown_all();
    return new_pml4;
}

mm_struct_t *vmm_mm_fork(mm_struct_t *src_mm) {
    if (!src_mm) return NULL;
    mm_struct_t *dst = vmm_mm_create_internal(false);
    if (!dst) return NULL;

    vmm_mm_lock(src_mm);
    dst->brk_start = src_mm->brk_start;
    dst->brk_current = src_mm->brk_current;
    dst->mmap_next = src_mm->mmap_next ? src_mm->mmap_next : MMAP_BASE;
    dst->tls_template_vaddr = src_mm->tls_template_vaddr;
    dst->tls_template_filesz = src_mm->tls_template_filesz;
    dst->tls_template_memsz = src_mm->tls_template_memsz;
    dst->tls_template_align = src_mm->tls_template_align;
    for (int i = 0; i < 4; i++) {
        dst->rlimit_cur[i] = src_mm->rlimit_cur[i];
        dst->rlimit_max[i] = src_mm->rlimit_max[i];
    }

    bool ok = fork_pml4_locked_mm(dst, src_mm->pml4, dst->pml4) &&
              clone_vma_list(&dst->vma_head, src_mm->vma_head, &dst->vma_count);
    if (ok) {
        if (vmm_virt_to_phys(dst->pml4, VMM_SIGTRAMP_VADDR) == 0) {
            u64 tramp_phys = vmm_ensure_sigtramp();
            if (tramp_phys) {
                vmm_map_page_noshot_mm(dst, dst->pml4, VMM_SIGTRAMP_VADDR, tramp_phys,
                                       VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_DONT_FREE);
            }
        }
        vmm_shootdown_mm_all(src_mm);
    }
    vmm_mm_unlock(src_mm);

    if (!ok) {
        vmm_mm_put(dst);
        return NULL;
    }
    return dst;
}

void vmm_switch_mm(mm_struct_t *old_mm, mm_struct_t *new_mm) {
    u32 cpu = percpu_is_ready() ? percpu_current_id() : 0;
    if (cpu >= 256) cpu = 0;
    u32 word = cpu >> 6;
    u64 bit  = 1ULL << (cpu & 63u);
    bool pcide = security_pcid_enabled();

    if (old_mm == new_mm) {
        if (new_mm) {
            __atomic_fetch_or(&new_mm->active_cpus[word], bit, __ATOMIC_SEQ_CST);
        }
        return;
    }

    if (old_mm) {
        __atomic_fetch_and(&old_mm->active_cpus[word], ~bit, __ATOMIC_SEQ_CST);
    }

    if (!new_mm) {
        u64 kphys = vmm_virt_hhdm_to_phys(vmm_get_kernel_pml4());
        u64 cr3_val = kphys;
        if (pcide) cr3_val |= CR3_NOFLUSH;
        write_cr3(cr3_val);
        return;
    }

    __atomic_fetch_or(&new_mm->active_cpus[word], bit, __ATOMIC_SEQ_CST);
    bool already_loaded = pcide && (new_mm->pcid != 0) &&
        ((__atomic_fetch_or(&new_mm->loaded_cpus[word], bit, __ATOMIC_SEQ_CST) & bit) != 0);

    u64 cr3_val = new_mm->pml4_phys;
    if (pcide) {
        cr3_val |= (u64)(new_mm->pcid & 0xFFFU);
        if (already_loaded) cr3_val |= CR3_NOFLUSH;
    }
    write_cr3(cr3_val);
}

/* ---- CoW fault handler ---- */
static const vma_t *find_vma_locked(const mm_struct_t *mm, u64 addr) {
    for (const vma_t *v = mm->vma_head; v; v = v->next) {
        if (addr >= v->start && addr < v->end) return v;
    }
    return NULL;
}

static bool handle_cow_fault_mm_locked(mm_struct_t *mm, u64 fault_addr) {
    u64 *pml4 = mm->pml4;
    u64 page_addr = fault_addr & ~0xFFFULL;
    u64 flags = vmm_get_pte_flags(pml4, page_addr);

    if (!(flags & VMM_FLAG_PRESENT) || !(flags & VMM_FLAG_USER)) return false;

    const vma_t *v = find_vma_locked(mm, page_addr);
    if (!(flags & VMM_FLAG_COW)) {
        /* Another thread in the same mm already promoted this CoW page before we took mm->lock */
        if (flags & VMM_FLAG_WRITE) {
            vmm_flush_tlb_page(page_addr);
            return true;
        }
        /* Shared file-backed VMA write promotion (page_mkwrite): mark writable & dirty */
        if (v && v->mapping && (v->flags & VMA_FLAG_SHARED) && (v->prot & PROT_WRITE)) {
            u64 phys = vmm_virt_to_phys(pml4, page_addr) & ~0xFFFULL;
            if (!phys) return false;
            u64 new_flags = flags | VMM_FLAG_WRITE;
            vmm_update_flags_noshot(pml4, page_addr, new_flags);
            vmm_shootdown_mm_page(mm, page_addr);
            page_t *pg = pmm_get_page(phys);
            if (pg) pagecache_mark_dirty(v->mapping, pg);
            __atomic_fetch_add(&g_stat_demand_faults, 1, __ATOMIC_RELAXED);
            return true;
        }
        return false;
    }

    if (v && !(v->prot & PROT_WRITE)) return false;

    if (v && (v->flags & VMA_FLAG_SHARED)) {
        u64 phys = vmm_virt_to_phys(pml4, page_addr) & ~0xFFFULL;
        if (!phys) return false;
        u64 new_flags = (flags & ~VMM_FLAG_COW) | VMM_FLAG_WRITE;
        vmm_update_flags_noshot(pml4, page_addr, new_flags);
        vmm_shootdown_mm_page(mm, page_addr);
        page_t *pg = pmm_get_page(phys);
        if (pg && v->mapping) pagecache_mark_dirty(v->mapping, pg);
        __atomic_fetch_add(&g_stat_demand_faults, 1, __ATOMIC_RELAXED);
        return true;
    }

    /* Check if this is a 2 MiB huge page CoW fault */
    u64 p4i = pml4_index(page_addr);
    u64 p3i = pdpt_index(page_addr);
    u64 p2i = pd_index(page_addr);
    if (pml4[p4i] & VMM_FLAG_PRESENT) {
        u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[p4i] & 0x000FFFFFFFFFF000ULL);
        if (pdpt[p3i] & VMM_FLAG_PRESENT) {
            u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[p3i] & 0x000FFFFFFFFFF000ULL);
            if ((pd[p2i] & VMM_FLAG_PRESENT) && (pd[p2i] & VMM_FLAG_HUGE)) {
                u64 huge_va = page_addr & ~(HUGE_PAGE_SIZE - 1);
                u64 old_phys = pd[p2i] & 0x000FFFFFFFE00000ULL;
                u64 hflags = pd[p2i] & 0xFFF0000000000FFFULL;
                u32 rc = pmm_page_refcount(old_phys);
                if (rc <= 1 && !(hflags & VMM_FLAG_DONT_FREE)) {
                    u64 nf = (hflags & ~VMM_FLAG_COW) | VMM_FLAG_WRITE;
                    pd[p2i] = old_phys | nf | VMM_FLAG_HUGE;
                    vmm_shootdown_mm_range(mm, huge_va, huge_va + HUGE_PAGE_SIZE, false);
                    __atomic_fetch_add(&g_stat_cow_faults, 1, __ATOMIC_RELAXED);
                    return true;
                }
                u64 new_phys = vmm_fail_inject_hit() ? 0 : pmm_alloc_pages(512);
                if (!new_phys) return false;
                memcpy(vmm_phys_to_virt(new_phys), vmm_phys_to_virt(old_phys), HUGE_PAGE_SIZE);
                u64 nf = (hflags & ~(VMM_FLAG_COW | VMM_FLAG_DONT_FREE)) | VMM_FLAG_WRITE;
                pd[p2i] = new_phys | nf | VMM_FLAG_HUGE;
                vmm_shootdown_mm_range(mm, huge_va, huge_va + HUGE_PAGE_SIZE, false);
                if (!(hflags & VMM_FLAG_DONT_FREE)) pmm_page_unref(old_phys);
                __atomic_fetch_add(&g_stat_cow_faults, 1, __ATOMIC_RELAXED);
                return true;
            }
        }
    }

    u64 old_phys = vmm_virt_to_phys(pml4, page_addr) & ~0xFFFULL;
    if (!old_phys) return false;

    /* Shared read-only zero page -> allocate fresh zeroed private writable page */
    if ((flags & VMM_FLAG_DONT_FREE) || (g_zero_page_phys && old_phys == g_zero_page_phys)) {
        u64 new_phys = vmm_fail_inject_hit() ? 0 : pmm_alloc_page();
        if (!new_phys) return false;
        memset(vmm_phys_to_virt(new_phys), 0, PAGE_SIZE);
        u64 new_flags = (flags & ~(VMM_FLAG_COW | VMM_FLAG_DONT_FREE)) | VMM_FLAG_WRITE;
        if (!vmm_map_page_noshot_mm(mm, pml4, page_addr, new_phys, new_flags)) {
            pmm_free_page(new_phys);
            return false;
        }
        vmm_shootdown_mm_page(mm, page_addr);
        __atomic_fetch_add(&g_stat_cow_faults, 1, __ATOMIC_RELAXED);
        return true;
    }

    u32 rc = pmm_page_refcount(old_phys);
    if (rc <= 1) {
        u64 new_flags = (flags & ~VMM_FLAG_COW) | VMM_FLAG_WRITE;
        vmm_update_flags_noshot(pml4, page_addr, new_flags);
        vmm_shootdown_mm_page(mm, page_addr);
        __atomic_fetch_add(&g_stat_cow_faults, 1, __ATOMIC_RELAXED);
        return true;
    }

    u64 new_phys = vmm_fail_inject_hit() ? 0 : pmm_alloc_page();
    if (!new_phys) return false;
    bool relocked = false;
    if (!vmm_cgroup_reserve_locked(mm, 1, &relocked)) {
        pmm_free_page(new_phys);
        return false;
    }
    if (relocked) {
        /* Re-validate CoW mapping after temporary unlock */
        u64 rf = vmm_get_pte_flags(pml4, page_addr);
        if (!(rf & VMM_FLAG_PRESENT) || !(rf & VMM_FLAG_COW)) {
            vmm_cgroup_unreserve(mm, 1);
            pmm_free_page(new_phys);
            return (rf & VMM_FLAG_WRITE) != 0;
        }
    }

    memcpy(vmm_phys_to_virt(new_phys), vmm_phys_to_virt(old_phys), PAGE_SIZE);

    u64 new_flags = (flags & ~(VMM_FLAG_COW | VMM_FLAG_MADV_FREE)) | VMM_FLAG_WRITE;
    if (!vmm_map_page_noshot_mm(mm, pml4, page_addr, new_phys, new_flags)) {
        vmm_cgroup_unreserve(mm, 1);
        pmm_free_page(new_phys);
        return false;
    }
    vmm_account_rss_delta(mm, 1);
    vmm_shootdown_mm_page(mm, page_addr);

    /* Release old physical frame ONLY AFTER shootdown across active CPUs */
    pmm_page_unref(old_phys);
    __atomic_fetch_add(&g_stat_cow_faults, 1, __ATOMIC_RELAXED);
    return true;
}

bool vmm_handle_cow_fault(u64 *pml4, u64 fault_addr) {
    task_t *t = sched_current();
    if (t && t->mm && t->mm->pml4 == pml4) {
        vmm_mm_lock(t->mm);
        bool ok = handle_cow_fault_mm_locked(t->mm, fault_addr);
        vmm_mm_unlock(t->mm);
        return ok;
    }
    return false;
}

/* ---- VMA helpers & syscalls ---- */
static inline u64 align_up_u64(u64 val, u64 align) {
    return (val + align - 1ULL) & ~(align - 1ULL);
}

static const vma_t *vma_find_overlap_locked(const mm_struct_t *mm, u64 start, u64 end) {
    for (const vma_t *v = mm->vma_head; v; v = v->next) {
        if (v->start < end && start < v->end) return v;
    }
    return NULL;
}

static bool vma_overlaps_locked(const mm_struct_t *mm, u64 start, u64 end) {
    return vma_find_overlap_locked(mm, start, end) != NULL;
}

static bool vma_remove_range_locked(mm_struct_t *mm, u64 start, u64 end) {
    vma_t **pp = &mm->vma_head;
    while (*pp) {
        vma_t *v = *pp;
        if (v->end <= start || v->start >= end) {
            pp = &v->next;
            continue;
        }
        if (start <= v->start && end >= v->end) {
            *pp = v->next;
            if (v->file) vfs_file_release(v->file);
            if (v->mapping) pagecache_put_as(v->mapping);
            kfree(v);
            if (mm->vma_count > 0) mm->vma_count--;
            continue;
        }
        if (start <= v->start && end < v->end) {
            if (v->file) v->pgoff += (usize)((end - v->start) >> PAGE_SHIFT);
            v->start = end;
            pp = &v->next;
            continue;
        }
        if (start > v->start && end >= v->end) {
            v->end = start;
            pp = &v->next;
            continue;
        }
        /* Split middle: [v->start .. start) + [end .. v->end) */
        vma_t *tail = (vma_t *)kmalloc(sizeof(vma_t));
        if (!tail) return false;
        memcpy(tail, v, sizeof(*tail));
        if (tail->file) {
            vfs_file_retain(tail->file);
            tail->pgoff += (usize)((end - v->start) >> PAGE_SHIFT);
        }
        if (tail->mapping) pagecache_get_as(tail->mapping);
        tail->start = end;
        tail->next = v->next;
        v->end = start;
        v->next = tail;
        mm->vma_count++;
        pp = &tail->next;
    }
    return true;
}

static bool pt_table_is_empty(const u64 *tbl) {
    for (int z = 0; z < 512; z++) {
        if (tbl[z] != 0) return false;
    }
    return true;
}

static void vmm_mm_release_pt_pages(mm_struct_t *mm, const u64 *freed_pts, u32 npt) {
    if (npt == 0) return;
    u64 dec = 0;
    for (u32 k = 0; k < npt; k++) {
        pmm_free_page(freed_pts[k]);
        dec++;
    }
    if (mm && dec > 0) {
        u64 actual_dec = 0;
        for (;;) {
            u64 cur = __atomic_load_n(&mm->pt_pages, __ATOMIC_RELAXED);
            u64 nxt = (cur >= dec) ? (cur - dec) : 0;
            actual_dec = cur - nxt;
            if (__atomic_compare_exchange_n(&mm->pt_pages, &cur, nxt, false,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                break;
        }
        if (mm->owner_cg && actual_dec > 0) {
            cgroup_uncharge_memory(mm->owner_cg, actual_dec * PAGE_SIZE);
        }
    }
}

static void unmap_range_batched_locked(mm_struct_t *mm, u64 vaddr, usize pages) {
    if (!mm || !mm->pml4 || pages == 0) return;
    u64 *pml4 = mm->pml4;
    u64 start = vaddr & ~0xFFFULL;
    u64 end = start + (u64)pages * PAGE_SIZE;
    if (end < start) end = USER_ADDR_MAX + 1ULL;

    u64 freed[64];
    u32 nf = 0;
    u64 freed_pts[64];
    u32 npt = 0;
    u64 batch_start = start;
    u64 rss_freed_pages = 0;
    u64 madv_dropped = 0;

    for (u64 va = start; va < end; ) {
        u64 p4i = pml4_index(va);
        if (!(pml4[p4i] & VMM_FLAG_PRESENT)) {
            u64 next = (va & ~((1ULL << 39) - 1ULL)) + (1ULL << 39);
            if (next <= va) break;
            va = next;
            continue;
        }
        u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[p4i] & 0x000FFFFFFFFFF000ULL);
        u64 p3i = pdpt_index(va);
        if (!(pdpt[p3i] & VMM_FLAG_PRESENT)) {
            u64 next = (va & ~((1ULL << 30) - 1ULL)) + (1ULL << 30);
            if (next <= va) break;
            va = next;
            continue;
        }
        u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[p3i] & 0x000FFFFFFFFFF000ULL);
        u64 p2i = pd_index(va);
        if (!(pd[p2i] & VMM_FLAG_PRESENT)) {
            u64 next = (va & ~(HUGE_PAGE_SIZE - 1ULL)) + HUGE_PAGE_SIZE;
            if (next <= va) break;
            va = next;
            continue;
        }
        if (pd[p2i] & VMM_FLAG_HUGE) {
            u64 huge_base = va & ~(HUGE_PAGE_SIZE - 1ULL);
            u64 huge_end  = huge_base + HUGE_PAGE_SIZE;
            if (huge_base >= start && huge_end <= end) {
                u64 fl = pd[p2i];
                u64 phys = fl & 0x000FFFFFFFE00000ULL;
                pd[p2i] = 0;
                if (!(fl & VMM_FLAG_DONT_FREE) && phys) {
                    if (nf == 0) batch_start = huge_base;
                    freed[nf++] = phys;
                    rss_freed_pages += 512ULL;
                } else {
                    vmm_shootdown_mm_range(mm, huge_base, huge_end, false);
                }
                if (nf >= 64) {
                    vmm_shootdown_mm_range(mm, batch_start, huge_end, false);
                    for (u32 k = 0; k < nf; k++) pmm_page_unref(freed[k]);
                    nf = 0;
                }
            }
            va = huge_end;
            continue;
        }

        u64 *pt = (u64 *)vmm_phys_to_virt(pd[p2i] & 0x000FFFFFFFFFF000ULL);
        u64 next_2m = (va & ~(HUGE_PAGE_SIZE - 1ULL)) + HUGE_PAGE_SIZE;
        u64 chunk_end = (end < next_2m) ? end : next_2m;
        for (; va < chunk_end; va += PAGE_SIZE) {
            u64 p1i = pt_index(va);
            if (!(pt[p1i] & VMM_FLAG_PRESENT)) {
                if (vmm_pte_is_swap(pt[p1i])) {
                    u64 spe = pt[p1i];
                    pt[p1i] = 0;
                    swap_pte_put(spe);
                }
                continue;
            }
            u64 fl = pt[p1i];
            u64 phys = fl & 0x000FFFFFFFFFF000ULL;
            pt[p1i] = 0;
            if (fl & VMM_FLAG_MADV_FREE) madv_dropped++;
            if (!(fl & VMM_FLAG_DONT_FREE) && phys) {
                if (nf == 0) batch_start = va;
                freed[nf++] = phys;
                rss_freed_pages += 1ULL;
                if (nf >= 64) {
                    vmm_shootdown_mm_range(mm, batch_start, va + PAGE_SIZE, false);
                    for (u32 k = 0; k < nf; k++) pmm_page_unref(freed[k]);
                    nf = 0;
                }
            } else {
                vmm_shootdown_mm_page(mm, va);
            }
        }

        if (pt_table_is_empty(pt)) {
            u64 pt_phys = pd[p2i] & 0x000FFFFFFFFFF000ULL;
            pd[p2i] = 0;
            freed_pts[npt++] = pt_phys;
            if (pt_table_is_empty(pd)) {
                u64 pd_phys = pdpt[p3i] & 0x000FFFFFFFFFF000ULL;
                pdpt[p3i] = 0;
                freed_pts[npt++] = pd_phys;
                if (pt_table_is_empty(pdpt)) {
                    u64 pdpt_phys = pml4[p4i] & 0x000FFFFFFFFFF000ULL;
                    pml4[p4i] = 0;
                    freed_pts[npt++] = pdpt_phys;
                }
            }
            if (npt >= 60) {
                vmm_shootdown_mm_range(mm, start, end, true);
                for (u32 k = 0; k < nf; k++) pmm_page_unref(freed[k]);
                nf = 0;
                vmm_mm_release_pt_pages(mm, freed_pts, npt);
                npt = 0;
            }
        }
    }

    if (npt > 0) {
        vmm_shootdown_mm_range(mm, start, end, true);
        for (u32 k = 0; k < nf; k++) {
            pmm_page_unref(freed[k]);
        }
        nf = 0;
        vmm_mm_release_pt_pages(mm, freed_pts, npt);
        npt = 0;
    } else if (nf > 0) {
        vmm_shootdown_mm_range(mm, batch_start, end, false);
        for (u32 k = 0; k < nf; k++) {
            pmm_page_unref(freed[k]);
        }
    }
    if (madv_dropped > 0) {
        for (;;) {
            u64 mf = __atomic_load_n(&g_stat_madv_free_pages, __ATOMIC_RELAXED);
            u64 nxt = (mf >= madv_dropped) ? (mf - madv_dropped) : 0;
            if (__atomic_compare_exchange_n(&g_stat_madv_free_pages, &mf, nxt, false,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                break;
        }
    }
    if (rss_freed_pages > 0) {
        vmm_account_rss_delta(mm, -(i64)rss_freed_pages);
        vmm_cgroup_unreserve(mm, rss_freed_pages);
    }
}

void *vmm_mm_mmap_fd(mm_struct_t *mm, void *addr, usize length, u32 prot, u32 flags,
                     int fd, usize offset) {
    if (!mm || !mm->pml4 || length == 0) return MAP_FAILED;

    task_t *cur = sched_current();
    if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
        kprintf_color(0xFFFF5555, "[SEC-AUDIT] W^X violation denied (mmap) pid=%lu prot=0x%x\n",
                      cur ? cur->id : 0, prot);
        return MAP_FAILED;
    }
    if ((prot & PROT_EXEC) && cur && cur->mm == mm && !vmm_caller_has_jit_exec(cur, mm)) {
        kprintf_color(0xFFFF5555, "[SEC-AUDIT] JIT EXEC denied (mmap, missing YAM_PERM_EXEC) pid=%lu\n",
                      cur->id);
        return MAP_FAILED;
    }

    bool is_huge = (flags & MAP_HUGETLB) != 0;
    u64 align = is_huge ? HUGE_PAGE_SIZE : PAGE_SIZE;
    usize pages = (length + PAGE_SIZE - 1) / PAGE_SIZE;
    usize size  = is_huge ? (usize)align_up_u64((u64)length, HUGE_PAGE_SIZE) : (pages * PAGE_SIZE);
    pages = size / PAGE_SIZE;

    file_t *mfile = NULL;
    address_space_t *mas = NULL;
    u64 fb_phys = 0;
    usize fb_size = 0;
    bool fb_map = false;
    if (!(flags & MAP_ANONYMOUS) && fd >= 0) {
        if ((offset & (PAGE_SIZE - 1)) != 0) return MAP_FAILED;
        if (vfs_fb_mmap_info(fd, &fb_phys, &fb_size)) {
            fb_map = true;
            if (offset >= fb_size || size > fb_size - offset) return MAP_FAILED;
        } else {
            mfile = vfs_file_get_for_mmap(fd, &mas);
            if (!mfile || !mas) {
                if (mfile) vfs_file_release(mfile);
                if (mas) pagecache_put_as(mas);
                return MAP_FAILED;
            }
        }
    }

    vma_t *vma = (vma_t *)kmalloc(sizeof(vma_t));
    if (!vma) {
        if (mfile) vfs_file_release(mfile);
        if (mas) pagecache_put_as(mas);
        return MAP_FAILED;
    }
    memset(vma, 0, sizeof(*vma));

    vmm_mm_lock(mm);
    if (vmm_rlimit_limited(mm->rlimit_cur[0])) {
        u64 vma_bytes = 0;
        for (const vma_t *vv = mm->vma_head; vv; vv = vv->next) {
            vma_bytes += (vv->end - vv->start);
        }
        if (vma_bytes > mm->rlimit_cur[0] ||
            (u64)size > mm->rlimit_cur[0] - vma_bytes) {
            vmm_mm_unlock(mm);
            if (mfile) vfs_file_release(mfile);
            if (mas) pagecache_put_as(mas);
            kfree(vma);
            return MAP_FAILED;
        }
    }
    if (mm->vma_count >= VMM_MAX_VMAS_PER_MM && !(flags & MAP_FIXED)) {
        vmm_mm_unlock(mm);
        if (mfile) vfs_file_release(mfile);
        if (mas) pagecache_put_as(mas);
        kfree(vma);
        return MAP_FAILED;
    }
    if (mm->mmap_next == 0) mm->mmap_next = MMAP_BASE;

    u64 vaddr = 0;
    if (flags & MAP_FIXED) {
        vaddr = (u64)addr & ~(align - 1ULL);
        if (vaddr < PAGE_SIZE || vaddr + size <= vaddr || vaddr + size - 1 > USER_ADDR_MAX ||
            (vaddr <= VMM_SIGTRAMP_VADDR && vaddr + size > VMM_SIGTRAMP_VADDR)) {
            vmm_mm_unlock(mm);
            if (mfile) vfs_file_release(mfile);
            if (mas) pagecache_put_as(mas);
            kfree(vma);
            return MAP_FAILED;
        }
        unmap_range_batched_locked(mm, vaddr, pages);
        vma_remove_range_locked(mm, vaddr, vaddr + size);
    } else if (addr != NULL) {
        u64 hint = align_up_u64((u64)addr, align);
        if (hint >= PAGE_SIZE && hint + size > hint && hint + size - 1 <= USER_ADDR_MAX &&
            !(hint <= VMM_SIGTRAMP_VADDR && hint + size > VMM_SIGTRAMP_VADDR) &&
            !vma_overlaps_locked(mm, hint, hint + size)) {
            vaddr = hint;
        }
    }

    if (vaddr == 0) {
        bool wrapped = false;
        vaddr = align_up_u64(mm->mmap_next, align);
        for (;;) {
            if (vaddr + size <= vaddr || vaddr + size >= VMM_SIGTRAMP_VADDR) {
                if (!wrapped) {
                    wrapped = true;
                    vaddr = align_up_u64(MMAP_LOW_BASE, align);
                    continue;
                }
                vmm_mm_unlock(mm);
                if (mfile) vfs_file_release(mfile);
                if (mas) pagecache_put_as(mas);
                kfree(vma);
                return MAP_FAILED;
            }
            if (vaddr <= VMM_SIGTRAMP_VADDR && vaddr + size > VMM_SIGTRAMP_VADDR) {
                if (!wrapped) {
                    wrapped = true;
                    vaddr = align_up_u64(MMAP_LOW_BASE, align);
                    continue;
                }
                vmm_mm_unlock(mm);
                if (mfile) vfs_file_release(mfile);
                if (mas) pagecache_put_as(mas);
                kfree(vma);
                return MAP_FAILED;
            }
            const vma_t *ov = vma_find_overlap_locked(mm, vaddr, vaddr + size);
            if (!ov) break;
            u64 next = align_up_u64(ov->end, align);
            if (next <= vaddr) {
                vmm_mm_unlock(mm);
                if (mfile) vfs_file_release(mfile);
                if (mas) pagecache_put_as(mas);
                kfree(vma);
                return MAP_FAILED;
            }
            vaddr = next;
        }
        mm->mmap_next = vaddr + size;
    }

    vma->start   = vaddr;
    vma->end     = vaddr + size;
    vma->flags   = flags;
    if (flags & MAP_SHARED)    vma->flags |= VMA_FLAG_SHARED;
    if (flags & MAP_GROWSDOWN) {
        vma->flags |= VMA_FLAG_GROWSDOWN;
        vma->stack_limit = (vma->end > STACK_MAX_GROW_BYTES) ?
                           (vma->end - STACK_MAX_GROW_BYTES) : PAGE_SIZE;
    }
    if (is_huge) vma->flags |= VMA_FLAG_HUGEPAGE;
    vma->prot    = prot;
    vma->file    = mfile;
    vma->mapping = mas;
    vma->pgoff   = mfile ? (offset >> PAGE_SHIFT) : 0;
    vma->next    = mm->vma_head;
    mm->vma_head = vma;
    mm->vma_count++;

    /* Preserve eager zeroed mapping when !(flags & MAP_ANONYMOUS) && fd < 0
     * for existing dynamic-linker / p1_tlb_test callers. */
    if (!(flags & MAP_ANONYMOUS) && !mfile && !fb_map) {
        u64 pflags = VMM_FLAG_PRESENT;
        if (prot != PROT_NONE) pflags |= VMM_FLAG_USER;
        if (prot & PROT_WRITE) pflags |= VMM_FLAG_WRITE;
        if (!(prot & PROT_EXEC)) pflags |= VMM_FLAG_NX;

        if (is_huge) {
            for (usize off = 0; off < size; off += HUGE_PAGE_SIZE) {
                u64 phys = pmm_alloc_pages(512);
                if (!phys) {
                    unmap_range_batched_locked(mm, vaddr, off / PAGE_SIZE);
                    vma_remove_range_locked(mm, vaddr, vaddr + size);
                    vmm_mm_unlock(mm);
                    return MAP_FAILED;
                }
                if (mm->owner_cg && !cgroup_charge_memory(mm->owner_cg, HUGE_PAGE_SIZE)) {
                    pmm_free_pages(phys, 512);
                    unmap_range_batched_locked(mm, vaddr, off / PAGE_SIZE);
                    vma_remove_range_locked(mm, vaddr, vaddr + size);
                    vmm_mm_unlock(mm);
                    return MAP_FAILED;
                }
                memset(vmm_phys_to_virt(phys), 0, HUGE_PAGE_SIZE);
                if (!vmm_map_huge_page_noshot_mm(mm, mm->pml4, vaddr + off, phys, pflags)) {
                    if (mm->owner_cg) cgroup_uncharge_memory(mm->owner_cg, HUGE_PAGE_SIZE);
                    pmm_free_pages(phys, 512);
                    unmap_range_batched_locked(mm, vaddr, off / PAGE_SIZE);
                    vma_remove_range_locked(mm, vaddr, vaddr + size);
                    vmm_mm_unlock(mm);
                    return MAP_FAILED;
                }
                vmm_account_rss_delta(mm, 512);
                if (mm->owner_cg) cgroup_charge_rss(mm->owner_cg, 512);
            }
        } else {
            for (usize i = 0; i < pages; i++) {
                u64 phys = pmm_alloc_page();
                if (!phys) {
                    unmap_range_batched_locked(mm, vaddr, i);
                    vma_remove_range_locked(mm, vaddr, vaddr + size);
                    vmm_mm_unlock(mm);
                    return MAP_FAILED;
                }
                if (mm->owner_cg && !cgroup_charge_memory(mm->owner_cg, PAGE_SIZE)) {
                    pmm_free_page(phys);
                    unmap_range_batched_locked(mm, vaddr, i);
                    vma_remove_range_locked(mm, vaddr, vaddr + size);
                    vmm_mm_unlock(mm);
                    return MAP_FAILED;
                }
                memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
                if (!vmm_map_page_noshot_mm(mm, mm->pml4, vaddr + i * PAGE_SIZE, phys, pflags)) {
                    if (mm->owner_cg) cgroup_uncharge_memory(mm->owner_cg, PAGE_SIZE);
                    pmm_free_page(phys);
                    unmap_range_batched_locked(mm, vaddr, i);
                    vma_remove_range_locked(mm, vaddr, vaddr + size);
                    vmm_mm_unlock(mm);
                    return MAP_FAILED;
                }
                vmm_account_rss_delta(mm, 1);
                if (mm->owner_cg) cgroup_charge_rss(mm->owner_cg, 1);
            }
        }
        vmm_shootdown_mm_range(mm, vaddr, vaddr + size, false);
    } else if (fb_map) {
        /* Phase 4 t5: map the Limine/GOP linear framebuffer pages directly.
         * DONT_FREE keeps munmap/exit from returning device memory to the PMM. */
        u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_NX | VMM_FLAG_DONT_FREE;
        if (prot & PROT_WRITE) pflags |= VMM_FLAG_WRITE;
        u64 base_phys = fb_phys + (u64)offset;
        for (usize i = 0; i < pages; i++) {
            if (!vmm_map_page_noshot_mm(mm, mm->pml4, vaddr + i * PAGE_SIZE,
                                        base_phys + (u64)i * PAGE_SIZE, pflags)) {
                unmap_range_batched_locked(mm, vaddr, i);
                vma_remove_range_locked(mm, vaddr, vaddr + size);
                vmm_mm_unlock(mm);
                return MAP_FAILED;
            }
        }
        vmm_shootdown_mm_range(mm, vaddr, vaddr + size, false);
    }

    vmm_mm_unlock(mm);
    return (void *)vaddr;
}

void *vmm_mm_mmap(mm_struct_t *mm, void *addr, usize length, u32 prot, u32 flags) {
    return vmm_mm_mmap_fd(mm, addr, length, prot, flags, -1, 0);
}

void *sys_mmap(void *addr, usize length, u32 prot, u32 flags, int fd, usize offset) {
    task_t *t = sched_current();
    if (!t || !t->mm) return MAP_FAILED;
    if ((prot & PROT_EXEC) && ((prot & PROT_WRITE) == 0) &&
        !yamgraph_task_check_cap(t, YAM_CAP_EXEC, YAM_PERM_EXEC)) {
        kprintf_color(0xFFFF5555, "[SEC-AUDIT] cap_deny mmap PROT_EXEC pid=%lu uid=%u\n",
                      t->id, t->uid);
        return MAP_FAILED;
    }
    return vmm_mm_mmap_fd(t->mm, addr, length, prot, flags, fd, offset);
}

u64 vmm_map_shared_phys(mm_struct_t *mm, u64 phys_base, usize pages) {
    if (!mm || !phys_base || pages == 0) return 0;
    usize size = pages * PAGE_SIZE;
    vma_t *vma = (vma_t *)kmalloc(sizeof(vma_t));
    if (!vma) return 0;
    memset(vma, 0, sizeof(*vma));

    vmm_mm_lock(mm);
    if (mm->mmap_next == 0) mm->mmap_next = MMAP_BASE;
    u64 vaddr = align_up_u64(mm->mmap_next, PAGE_SIZE);
    for (;;) {
        if (vaddr + size <= vaddr || vaddr + size >= VMM_SIGTRAMP_VADDR) {
            vmm_mm_unlock(mm);
            kfree(vma);
            return 0;
        }
        const vma_t *ov = vma_find_overlap_locked(mm, vaddr, vaddr + size);
        if (!ov) break;
        vaddr = align_up_u64(ov->end, PAGE_SIZE);
    }
    mm->mmap_next = vaddr + size;

    vma->start = vaddr;
    vma->end   = vaddr + size;
    vma->flags = MAP_SHARED | VMA_FLAG_SHARED | VMA_FLAG_READ | VMA_FLAG_WRITE;
    vma->prot  = PROT_READ | PROT_WRITE;
    vma->next  = mm->vma_head;
    mm->vma_head = vma;
    mm->vma_count++;

    u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITE | VMM_FLAG_NX | VMM_FLAG_DONT_FREE;
    for (usize i = 0; i < pages; i++) {
        if (!vmm_map_page_noshot_mm(mm, mm->pml4, vaddr + i * PAGE_SIZE, phys_base + i * PAGE_SIZE, pflags)) {
            unmap_range_batched_locked(mm, vaddr, i);
            vma_remove_range_locked(mm, vaddr, vaddr + size);
            vmm_mm_unlock(mm);
            return 0;
        }
    }
    vmm_shootdown_mm_range(mm, vaddr, vaddr + size, false);
    vmm_mm_unlock(mm);
    return vaddr;
}

u64 vmm_map_shm_pages(mm_struct_t *mm, const u64 *phys_list, usize chunk_count,
                      bool hugepage, u32 prot) {
    if (!mm || !phys_list || chunk_count == 0) return 0;
    u64 align = hugepage ? HUGE_PAGE_SIZE : PAGE_SIZE;
    usize size = chunk_count * (usize)align;
    vma_t *vma = (vma_t *)kmalloc(sizeof(vma_t));
    if (!vma) return 0;
    memset(vma, 0, sizeof(*vma));

    vmm_mm_lock(mm);
    if (mm->mmap_next == 0) mm->mmap_next = MMAP_BASE;
    u64 vaddr = align_up_u64(mm->mmap_next, align);
    for (;;) {
        if (vaddr + size <= vaddr || vaddr + size >= VMM_SIGTRAMP_VADDR) {
            vmm_mm_unlock(mm);
            kfree(vma);
            return 0;
        }
        const vma_t *ov = vma_find_overlap_locked(mm, vaddr, vaddr + size);
        if (!ov) break;
        vaddr = align_up_u64(ov->end, align);
    }
    mm->mmap_next = vaddr + size;

    vma->start = vaddr;
    vma->end   = vaddr + size;
    vma->flags = MAP_SHARED | VMA_FLAG_SHARED | VMA_FLAG_READ |
                 ((prot & PROT_WRITE) ? VMA_FLAG_WRITE : 0) |
                 (hugepage ? VMA_FLAG_HUGEPAGE : 0);
    vma->prot  = prot | PROT_READ;
    vma->next  = mm->vma_head;
    mm->vma_head = vma;
    mm->vma_count++;

    u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_DONT_FREE |
                 ((prot & PROT_WRITE) ? VMM_FLAG_WRITE : 0) |
                 (!(prot & PROT_EXEC) ? VMM_FLAG_NX : 0);

    for (usize i = 0; i < chunk_count; i++) {
        u64 va = vaddr + (u64)i * align;
        bool ok = hugepage
                      ? vmm_map_huge_page_noshot_mm(mm, mm->pml4, va, phys_list[i], pflags)
                      : vmm_map_page_noshot_mm(mm, mm->pml4, va, phys_list[i], pflags);
        if (!ok) {
            usize mapped_4k = (usize)i * (hugepage ? 512u : 1u);
            unmap_range_batched_locked(mm, vaddr, mapped_4k);
            vma_remove_range_locked(mm, vaddr, vaddr + size);
            vmm_mm_unlock(mm);
            return 0;
        }
    }
    vmm_shootdown_mm_range(mm, vaddr, vaddr + size, false);
    vmm_mm_unlock(mm);
    return vaddr;
}

int sys_munmap(void *addr, usize length) {
    if (!addr || length == 0) return -1;
    u64 vaddr = (u64)addr & ~0xFFFULL;
    usize pages = (length + PAGE_SIZE - 1) / PAGE_SIZE;
    usize size  = pages * PAGE_SIZE;

    task_t *t = sched_current();
    if (!t || !t->mm || !t->mm->pml4) return -1;
    mm_struct_t *mm = t->mm;

    vmm_mm_lock(mm);
    unmap_range_batched_locked(mm, vaddr, pages);
    vma_remove_range_locked(mm, vaddr, vaddr + size);
    vmm_mm_unlock(mm);
    return 0;
}

int sys_msync(void *addr, usize length, int flags) {
    (void)flags;
    if (!addr || length == 0) return 0;
    u64 vaddr = (u64)addr & ~0xFFFULL;
    u64 end = align_up_u64((u64)addr + length, PAGE_SIZE);
    task_t *t = sched_current();
    if (!t || !t->mm) return -1;
    mm_struct_t *mm = t->mm;

    address_space_t *targets[8];
    int n_targets = 0;
    vmm_mm_lock(mm);
    for (vma_t *v = mm->vma_head; v && n_targets < 8; v = v->next) {
        if (v->end <= vaddr || v->start >= end) continue;
        if (v->mapping && (v->flags & VMA_FLAG_SHARED)) {
            targets[n_targets++] = pagecache_get_as(v->mapping);
        }
    }
    vmm_mm_unlock(mm);

    for (int i = 0; i < n_targets; i++) {
        if (targets[i]) {
            (void)pagecache_writeback_as(targets[i]);
            pagecache_put_as(targets[i]);
        }
    }
    return 0;
}

int sys_mprotect(void *addr, usize length, u32 prot) {
    if (length == 0) return 0;
    u64 vaddr = (u64)addr & ~0xFFFULL;
    usize pages = (length + PAGE_SIZE - 1) / PAGE_SIZE;
    usize size  = pages * PAGE_SIZE;

    task_t *t = sched_current();
    if (!t || !t->mm || !t->mm->pml4) return -1;
    if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
        kprintf_color(0xFFFF5555, "[SEC-AUDIT] W^X violation denied (mprotect) pid=%lu prot=0x%x\n",
                      t->id, prot);
        return -1;
    }
    mm_struct_t *mm = t->mm;

    vmm_mm_lock(mm);
    if (prot & PROT_EXEC) {
        if (!yamgraph_task_check_cap(t, YAM_CAP_EXEC, YAM_PERM_EXEC)) {
            kprintf_color(0xFFFF5555, "[SEC-AUDIT] cap_deny mprotect PROT_EXEC pid=%lu\n", t->id);
            return -1;
        }
        bool already_all_exec = false;
        for (vma_t *v = mm->vma_head; v; v = v->next) {
            if (v->start <= vaddr && v->end >= vaddr + size && (v->prot & PROT_EXEC)) {
                already_all_exec = true;
                break;
            }
        }
        if (!already_all_exec && !vmm_caller_has_jit_exec(t, mm)) {
            vmm_mm_unlock(mm);
            kprintf_color(0xFFFF5555,
                          "[SEC-AUDIT] JIT EXEC denied (mprotect, missing YAM_PERM_EXEC) pid=%lu addr=0x%lx\n",
                          t->id, vaddr);
            return -1;
        }
    }
    bool touched = false;
    u64 end = vaddr + size;
    for (u64 va = vaddr; va < end; ) {
        if (!(mm->pml4[pml4_index(va)] & VMM_FLAG_PRESENT)) {
            u64 next = (va & ~((1ULL << 39) - 1ULL)) + (1ULL << 39);
            if (next <= va) break;
            va = next;
            continue;
        }
        u64 *pdpt = (u64 *)vmm_phys_to_virt(mm->pml4[pml4_index(va)] & 0x000FFFFFFFFFF000ULL);
        if (!(pdpt[pdpt_index(va)] & VMM_FLAG_PRESENT)) {
            u64 next = (va & ~((1ULL << 30) - 1ULL)) + (1ULL << 30);
            if (next <= va) break;
            va = next;
            continue;
        }
        u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[pdpt_index(va)] & 0x000FFFFFFFFFF000ULL);
        if (!(pd[pd_index(va)] & VMM_FLAG_PRESENT)) {
            u64 next = (va & ~(HUGE_PAGE_SIZE - 1ULL)) + HUGE_PAGE_SIZE;
            if (next <= va) break;
            va = next;
            continue;
        }
        u64 old_flags = vmm_get_pte_flags(mm->pml4, va);
        if (old_flags & VMM_FLAG_PRESENT) {
            u64 new_flags = VMM_FLAG_PRESENT;
            if (prot != PROT_NONE) new_flags |= VMM_FLAG_USER;
            if ((prot & PROT_WRITE) && !(old_flags & VMM_FLAG_COW)) new_flags |= VMM_FLAG_WRITE;
            if (!(prot & PROT_EXEC)) new_flags |= VMM_FLAG_NX;
            if (old_flags & VMM_FLAG_COW) new_flags |= VMM_FLAG_COW;
            if (old_flags & VMM_FLAG_DONT_FREE) new_flags |= VMM_FLAG_DONT_FREE;
            if (vmm_update_flags_noshot(mm->pml4, va, new_flags)) touched = true;
        }
        va += (pd[pd_index(va)] & VMM_FLAG_HUGE) ? HUGE_PAGE_SIZE : PAGE_SIZE;
    }

    for (vma_t *v = mm->vma_head; v; v = v->next) {
        if (v->end <= vaddr || v->start >= vaddr + size) continue;
        u64 lo = (v->start > vaddr) ? v->start : vaddr;
        u64 hi = (v->end < vaddr + size) ? v->end : (vaddr + size);
        if (lo == v->start && hi == v->end) {
            v->prot = prot;
        } else {
            if (v->end > hi) {
                vma_t *suffix = (vma_t *)kmalloc(sizeof(vma_t));
                if (suffix) {
                    *suffix = *v;
                    if (suffix->file) {
                        vfs_file_retain(suffix->file);
                        suffix->pgoff += (usize)((hi - v->start) >> PAGE_SHIFT);
                    }
                    if (suffix->mapping) pagecache_get_as(suffix->mapping);
                    suffix->start = hi;
                    suffix->next = v->next;
                    v->next = suffix;
                    mm->vma_count++;
                }
            }
            if (v->start < lo) {
                vma_t *mid = (vma_t *)kmalloc(sizeof(vma_t));
                if (mid) {
                    *mid = *v;
                    if (mid->file) {
                        vfs_file_retain(mid->file);
                        mid->pgoff += (usize)((lo - v->start) >> PAGE_SHIFT);
                    }
                    if (mid->mapping) pagecache_get_as(mid->mapping);
                    mid->start = lo;
                    mid->end = hi;
                    mid->prot = prot;
                    mid->next = v->next;
                    v->end = lo;
                    v->next = mid;
                    mm->vma_count++;
                    v = mid;
                }
            } else {
                v->end = hi;
                v->prot = prot;
            }
        }
    }

    if (touched) {
        vmm_shootdown_mm_range(mm, vaddr, vaddr + size, false);
    }
    vmm_mm_unlock(mm);
    return 0;
}

int sys_madvise(void *addr, usize length, u32 advice) {
    if (length == 0) return 0;
    u64 raw = (u64)addr;
    if ((raw & 0xFFFULL) != 0) return -1;
    usize pages = (length + PAGE_SIZE - 1) / PAGE_SIZE;
    usize size  = pages * PAGE_SIZE;

    task_t *t = sched_current();
    if (!t || !t->mm || !t->mm->pml4) return -1;
    mm_struct_t *mm = t->mm;

    if (advice == MADV_NORMAL || advice == MADV_RANDOM || advice == MADV_SEQUENTIAL) {
        return 0;
    }

    vmm_mm_lock(mm);
    u64 end = raw + size;

    if (advice == MADV_DONTNEED) {
        unmap_range_batched_locked(mm, raw, pages);
        vmm_mm_unlock(mm);
        return 0;
    }

    if (advice == MADV_FREE) {
        u64 marked = 0;
        for (u64 va = raw; va < end; ) {
            u64 p4i = pml4_index(va);
            if (!(mm->pml4[p4i] & VMM_FLAG_PRESENT)) {
                u64 nxt = (va & ~((1ULL << 39) - 1ULL)) + (1ULL << 39);
                if (nxt <= va) break;
                va = nxt;
                continue;
            }
            u64 *pdpt = (u64 *)vmm_phys_to_virt(mm->pml4[p4i] & 0x000FFFFFFFFFF000ULL);
            u64 p3i = pdpt_index(va);
            if (!(pdpt[p3i] & VMM_FLAG_PRESENT)) {
                u64 nxt = (va & ~((1ULL << 30) - 1ULL)) + (1ULL << 30);
                if (nxt <= va) break;
                va = nxt;
                continue;
            }
            u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[p3i] & 0x000FFFFFFFFFF000ULL);
            u64 p2i = pd_index(va);
            if (!(pd[p2i] & VMM_FLAG_PRESENT) || (pd[p2i] & VMM_FLAG_HUGE)) {
                u64 nxt = (va & ~(HUGE_PAGE_SIZE - 1ULL)) + HUGE_PAGE_SIZE;
                if (nxt <= va) break;
                va = nxt;
                continue;
            }
            u64 *pt = (u64 *)vmm_phys_to_virt(pd[p2i] & 0x000FFFFFFFFFF000ULL);
            u64 next_2m = (va & ~(HUGE_PAGE_SIZE - 1ULL)) + HUGE_PAGE_SIZE;
            u64 chunk_end = (end < next_2m) ? end : next_2m;
            for (; va < chunk_end; va += PAGE_SIZE) {
                u64 p1i = pt_index(va);
                u64 pte = pt[p1i];
                if (!(pte & VMM_FLAG_PRESENT) || (pte & VMM_FLAG_DONT_FREE)) continue;
                /* Clear hardware Dirty bit (bit 6) and set software MADV_FREE bit (bit 11):
                 * any future write transparently flips Dirty back to 1 with ZERO #PF;
                 * clean pages can be lazily reaped by vmm_reclaim_madv_free under pressure. */
                if (!(pte & VMM_FLAG_MADV_FREE)) marked++;
                pt[p1i] = (pte & ~VMM_PTE_DIRTY_BIT) | VMM_FLAG_MADV_FREE;
            }
        }
        if (marked > 0) {
            __atomic_fetch_add(&g_stat_madv_free_pages, marked, __ATOMIC_RELAXED);
            vmm_shootdown_mm_range(mm, raw, end, false);
        }
        vmm_mm_unlock(mm);
        return 0;
    }

    if (advice == MADV_HUGEPAGE || advice == MADV_NOHUGEPAGE) {
        for (vma_t *v = mm->vma_head; v; v = v->next) {
            if (v->end <= raw || v->start >= end) continue;
            if (advice == MADV_HUGEPAGE) v->flags |= VMA_FLAG_HUGEPAGE;
            else v->flags &= ~VMA_FLAG_HUGEPAGE;
        }
        vmm_mm_unlock(mm);
        return 0;
    }

    if (advice == MADV_WILLNEED) {
        usize limit = pages < 64 ? pages : 64;
        for (usize i = 0; i < limit; i++) {
            u64 va = raw + i * PAGE_SIZE;
            if (vmm_virt_to_phys(mm->pml4, va)) continue;
            const vma_t *v = find_vma_locked(mm, va);
            if (!v || !v->mapping) continue;
            address_space_t *as = pagecache_get_as(v->mapping);
            u64 pgoff = v->pgoff + ((va - v->start) >> PAGE_SHIFT);
            vmm_mm_unlock(mm);
            bool hit = false;
            page_t *pg = pagecache_get_or_read(as, pgoff, &hit);
            if (pg) pmm_page_unref(page_to_phys(pg));
            pagecache_put_as(as);
            vmm_mm_lock(mm);
        }
        vmm_mm_unlock(mm);
        return 0;
    }

    vmm_mm_unlock(mm);
    return -1;
}

u64 vmm_reclaim_madv_free(u64 target_pages) {
    if (target_pages == 0) target_pages = 64;
    mm_struct_t *refs[64];
    u32 nr = 0;

    u64 lf = spin_lock_irqsave(&g_mm_list_lock);
    for (mm_struct_t *m = g_mm_list; m && nr < 64; m = m->list_next) {
        u32 users = __atomic_load_n(&m->mm_users, __ATOMIC_ACQUIRE);
        while (users > 0) {
            if (__atomic_compare_exchange_n(&m->mm_users, &users, users + 1u, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                refs[nr++] = m;
                break;
            }
        }
    }
    spin_unlock_irqrestore(&g_mm_list_lock, lf);

    u64 reclaimed = 0;
    for (u32 i = 0; i < nr; i++) {
        mm_struct_t *m = refs[i];
        if (reclaimed < target_pages) {
            vmm_mm_lock(m);
            reclaimed += vmm_mm_reap_madv_free_locked(m, target_pages - reclaimed);
            vmm_mm_unlock(m);
        }
        vmm_mm_put(m);
    }
    return reclaimed;
}

u64 vmm_reclaim_swap(u64 target_pages) {
    if (target_pages == 0) target_pages = 64;
    mm_struct_t *refs[64];
    u32 nr = 0;
    u64 lf = spin_lock_irqsave(&g_mm_list_lock);
    for (mm_struct_t *m = g_mm_list; m && nr < 64; m = m->list_next) {
        u32 users = __atomic_load_n(&m->mm_users, __ATOMIC_ACQUIRE);
        while (users > 0) {
            if (__atomic_compare_exchange_n(&m->mm_users, &users, users + 1u, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                refs[nr++] = m;
                break;
            }
        }
    }
    spin_unlock_irqrestore(&g_mm_list_lock, lf);

    u64 swapped = 0;
    for (u32 i = 0; i < nr; i++) {
        mm_struct_t *m = refs[i];
        if (swapped < target_pages) {
            vmm_mm_lock(m);
            swapped += vmm_swap_out_mm_locked(m, target_pages - swapped);
            vmm_mm_unlock(m);
        }
        vmm_mm_put(m);
    }
    return swapped;
}

void vmm_get_swap_stats(u64 *swap_out, u64 *swap_in) {
    if (swap_out) *swap_out = __atomic_load_n(&g_stat_swap_out_pages, __ATOMIC_RELAXED);
    if (swap_in)  *swap_in  = __atomic_load_n(&g_stat_swap_in_pages, __ATOMIC_RELAXED);
}

void vmm_mm_reap_pages(mm_struct_t *mm) {
    if (!mm) return;
    vmm_mm_lock(mm);
    (void)vmm_mm_reap_madv_free_locked(mm, ~0ULL);
    vmm_mm_unlock(mm);
}

void vmm_get_madv_stats(u64 *madv_free_pages, u64 *madv_free_reclaimed) {
    if (madv_free_pages)
        *madv_free_pages = __atomic_load_n(&g_stat_madv_free_pages, __ATOMIC_RELAXED);
    if (madv_free_reclaimed)
        *madv_free_reclaimed = __atomic_load_n(&g_stat_madv_free_reclaimed, __ATOMIC_RELAXED);
}

u64 sys_brk(u64 new_brk) {
    task_t *t = sched_current();
    if (!t || !t->mm) return 0;
    mm_struct_t *mm = t->mm;

    vmm_mm_lock(mm);
    if (mm->brk_start == 0) {
        mm->brk_start = USER_BRK_DEFAULT;
        mm->brk_current = USER_BRK_DEFAULT;
    }
    if (new_brk == 0 || new_brk < mm->brk_start) {
        u64 cur = mm->brk_current;
        vmm_mm_unlock(mm);
        return cur;
    }

    u64 old_brk = mm->brk_current;
    if (new_brk > old_brk) {
        if (vmm_rlimit_limited(mm->rlimit_cur[1])) {
            u64 base = mm->brk_start ? mm->brk_start : USER_BRK_DEFAULT;
            if (new_brk < base || (new_brk - base) > mm->rlimit_cur[1]) {
                vmm_mm_unlock(mm);
                return old_brk;
            }
        }
        u64 start = page_align_up(old_brk);
        u64 end = page_align_up(new_brk);
        if (mm->pml4) {
            for (u64 va = start; va < end; va += PAGE_SIZE) {
                if (vmm_virt_to_phys(mm->pml4, va)) continue;
                u64 phys = pmm_alloc_page();
                if (!phys) {
                    u64 cur = mm->brk_current;
                    vmm_mm_unlock(mm);
                    return cur;
                }
                if (mm->owner_cg && !cgroup_charge_memory(mm->owner_cg, PAGE_SIZE)) {
                    pmm_free_page(phys);
                    u64 cur = mm->brk_current;
                    vmm_mm_unlock(mm);
                    return cur;
                }
                memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
                if (!vmm_map_page_noshot_mm(mm, mm->pml4, va, phys,
                        VMM_FLAG_PRESENT | VMM_FLAG_WRITE | VMM_FLAG_USER | VMM_FLAG_NX)) {
                    if (mm->owner_cg) cgroup_uncharge_memory(mm->owner_cg, PAGE_SIZE);
                    pmm_free_page(phys);
                    u64 cur = mm->brk_current;
                    vmm_mm_unlock(mm);
                    return cur;
                }
                vmm_account_rss_delta(mm, 1);
                if (mm->owner_cg) cgroup_charge_rss(mm->owner_cg, 1);
            }
        }
    } else if (new_brk < old_brk && mm->pml4) {
        u64 start = page_align_up(new_brk);
        u64 end = page_align_up(old_brk);
        if (end > start) {
            usize pages = (usize)((end - start) / PAGE_SIZE);
            unmap_range_batched_locked(mm, start, pages);
        }
    }
    mm->brk_current = new_brk;
    u64 res = mm->brk_current;
    vmm_mm_unlock(mm);
    return res;
}

void vmm_destroy_task_vmas(task_t *t) {
    if (!t || !t->mm) return;
    vmm_destroy_vma_list(&t->mm->vma_head);
    t->mm->vma_count = 0;
}

bool vmm_clone_task_vmas(task_t *dst, const task_t *src) {
    if (!dst || !src || !dst->mm || !src->mm) return false;
    return clone_vma_list(&dst->mm->vma_head, src->mm->vma_head, &dst->mm->vma_count);
}

/* ---- Demand Paging (#PF handler) ---- */
bool vmm_handle_page_fault(u64 fault_addr, u64 error_code) {
    task_t *t = sched_current();
    if (!t || !t->mm || !t->mm->pml4) return false;
    mm_struct_t *mm = t->mm;

    (void)vmm_ensure_zero_page();
    vmm_mm_lock(mm);

    if ((error_code & 0x03) == 0x03) { /* Present + Write -> CoW or write violation */
        if (handle_cow_fault_mm_locked(mm, fault_addr)) {
            vmm_mm_unlock(mm);
            return true;
        }
        vmm_mm_unlock(mm);
        return false;
    }

    vma_t *found = NULL;
    u64 page_addr = fault_addr & ~0xFFFULL;
    for (vma_t *v = mm->vma_head; v; v = v->next) {
        if (fault_addr >= v->start && fault_addr < v->end) {
            found = v;
            break;
        }
    }

    /* Check MAP_GROWSDOWN guard-page stack auto-expansion */
    if (!found) {
        for (vma_t *v = mm->vma_head; v; v = v->next) {
            if ((v->flags & VMA_FLAG_GROWSDOWN) &&
                fault_addr < v->start &&
                page_addr >= v->stack_limit + PAGE_SIZE) {
                /* Keep at least 1 unmapped guard page below the expanded stack */
                if (!vma_overlaps_locked(mm, page_addr - PAGE_SIZE, v->start)) {
                    v->start = page_addr;
                    found = v;
                    __atomic_fetch_add(&g_stat_stack_grows, 1, __ATOMIC_RELAXED);
                    break;
                }
            }
        }
    }

    if (!found) {
        vmm_mm_unlock(mm);
        return false;
    }

    if (found->prot == PROT_NONE) {
        vmm_mm_unlock(mm);
        return false;
    }
    bool is_write = (error_code & 0x02) != 0;
    if (is_write && !(found->prot & PROT_WRITE)) {
        vmm_mm_unlock(mm);
        return false;
    }
    if ((error_code & 0x10) && !(found->prot & PROT_EXEC)) {
        vmm_mm_unlock(mm);
        return false;
    }

    /* Phase 8 t1: non-present swap PTE -> swap-in compressed page from zram/disk */
    {
        u64 raw_pte = vmm_pte_read(mm->pml4, page_addr);
        if (vmm_pte_is_swap(raw_pte)) {
            bool relocked = false;
            if (!vmm_cgroup_reserve_locked(mm, 1, &relocked)) {
                vmm_mm_unlock(mm);
                return false;
            }
            if (relocked) {
                if (vmm_virt_to_phys(mm->pml4, page_addr)) {
                    vmm_cgroup_unreserve(mm, 1);
                    vmm_flush_tlb_page(page_addr);
                    vmm_mm_unlock(mm);
                    return true;
                }
                u64 cur = vmm_pte_read(mm->pml4, page_addr);
                if (vmm_pte_is_swap(cur)) {
                    raw_pte = cur;
                } else {
                    vmm_cgroup_unreserve(mm, 1);
                    vmm_mm_unlock(mm);
                    return false;
                }
                found = (vma_t *)find_vma_locked(mm, page_addr);
                if (!found) {
                    vmm_cgroup_unreserve(mm, 1);
                    vmm_mm_unlock(mm);
                    return false;
                }
            }
            u64 phys = pmm_alloc_page();
            if (!phys) {
                (void)vmm_swap_out_mm_locked(mm, 16);
                phys = pmm_alloc_page();
            }
            if (!phys) {
                (void)vmm_swap_out_mm_locked(mm, 64);
                phys = pmm_alloc_page();
            }
            if (!phys) {
                vmm_cgroup_unreserve(mm, 1);
                vmm_mm_unlock(mm);
                return false;
            }
            if (swap_load_page(raw_pte, vmm_phys_to_virt(phys)) != 0) {
                memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
            }
            u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER;
            if (found->prot & PROT_WRITE) pflags |= VMM_FLAG_WRITE;
            if (!(found->prot & PROT_EXEC)) pflags |= VMM_FLAG_NX;
            if (!vmm_map_page_noshot_mm(mm, mm->pml4, page_addr, phys, pflags)) {
                vmm_cgroup_unreserve(mm, 1);
                pmm_free_page(phys);
                vmm_mm_unlock(mm);
                return false;
            }
            swap_pte_put(raw_pte);
            if (mm->owner_cg) {
                u64 sp = __atomic_load_n(&mm->owner_cg->swap_pages, __ATOMIC_RELAXED);
                while (sp > 0 &&
                       !__atomic_compare_exchange_n(&mm->owner_cg->swap_pages, &sp, sp - 1,
                                                    false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                }
            }
            vmm_account_rss_delta(mm, 1);
            vmm_flush_tlb_page(page_addr);
            __atomic_fetch_add(&g_stat_swap_in_pages, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_stat_demand_faults, 1, __ATOMIC_RELAXED);
            vmm_mm_unlock(mm);
            return true;
        }
    }

    /* Case A: Explicit 2 MiB HugePage VMA (only when aligned 2 MiB slice lies inside VMA) */
    if ((found->flags & VMA_FLAG_HUGEPAGE) &&
        (fault_addr & ~(HUGE_PAGE_SIZE - 1ULL)) >= found->start &&
        (fault_addr & ~(HUGE_PAGE_SIZE - 1ULL)) + HUGE_PAGE_SIZE <= found->end) {
        u64 huge_va = fault_addr & ~(HUGE_PAGE_SIZE - 1ULL);
        if (vmm_virt_to_phys(mm->pml4, huge_va)) {
            vmm_flush_tlb_page(huge_va);
            vmm_mm_unlock(mm);
            return true;
        }
        bool relocked = false;
        if (!vmm_cgroup_reserve_locked(mm, 512, &relocked)) {
            vmm_mm_unlock(mm);
            return false;
        }
        if (relocked && vmm_virt_to_phys(mm->pml4, huge_va)) {
            vmm_cgroup_unreserve(mm, 512);
            vmm_flush_tlb_page(huge_va);
            vmm_mm_unlock(mm);
            return true;
        }
        u64 phys = vmm_fail_inject_hit() ? 0 : pmm_alloc_pages(512);
        if (!phys) {
            vmm_cgroup_unreserve(mm, 512);
            vmm_mm_unlock(mm);
            return false;
        }
        memset(vmm_phys_to_virt(phys), 0, HUGE_PAGE_SIZE);
        u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER;
        if (found->prot & PROT_WRITE) pflags |= VMM_FLAG_WRITE;
        if (!(found->prot & PROT_EXEC)) pflags |= VMM_FLAG_NX;

        if (!vmm_map_huge_page_noshot_mm(mm, mm->pml4, huge_va, phys, pflags)) {
            vmm_cgroup_unreserve(mm, 512);
            pmm_free_pages(phys, 512);
            vmm_mm_unlock(mm);
            return false;
        }
        vmm_account_rss_delta(mm, 512);
        vmm_flush_tlb_page(huge_va);
        __atomic_fetch_add(&g_stat_huge_faults, 1, __ATOMIC_RELAXED);
        vmm_mm_unlock(mm);
        return true;
    }

    if (vmm_virt_to_phys(mm->pml4, page_addr)) {
        /* Another thread mapped this page while we waited on mm->lock */
        vmm_flush_tlb_page(page_addr);
        vmm_mm_unlock(mm);
        return true;
    }

    /* Case B: Unified Page-Cache File-Backed VMA */
    if (found->mapping) {
        address_space_t *as = pagecache_get_as(found->mapping);
        u64 file_pgoff = found->pgoff + ((page_addr - found->start) >> PAGE_SHIFT);
        bool is_shared = (found->flags & VMA_FLAG_SHARED) != 0;
        u32 vprot = found->prot;
        vmm_mm_unlock(mm);

        bool hit = false;
        page_t *pg = pagecache_get_or_read(as, file_pgoff, &hit);
        if (!pg) {
            pagecache_put_as(as);
            return false;
        }
        u64 phys = page_to_phys(pg);
        /* pg already carries +1 refcount from pagecache_get_or_read for this PTE */

        vmm_mm_lock(mm);
        const vma_t *recheck = find_vma_locked(mm, page_addr);
        if (!recheck || recheck->mapping != as ||
            vmm_virt_to_phys(mm->pml4, page_addr)) {
            vmm_mm_unlock(mm);
            pmm_page_unref(phys);
            pagecache_put_as(as);
            return (recheck != NULL);
        }

        u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER;
        if (!(vprot & PROT_EXEC)) pflags |= VMM_FLAG_NX;
        if (is_shared) {
            /* Map RO on initial read fault so first write triggers dirty tracking */
            if (is_write && (vprot & PROT_WRITE)) {
                pflags |= VMM_FLAG_WRITE;
                pagecache_mark_dirty(as, pg);
            }
        } else {
            /* MAP_PRIVATE over page cache: map read-only CoW */
            pflags |= VMM_FLAG_COW;
        }

        bool ok = vmm_map_page_noshot_mm(mm, mm->pml4, page_addr, phys, pflags);
        if (!ok) {
            vmm_mm_unlock(mm);
            pmm_page_unref(phys);
            pagecache_put_as(as);
            return false;
        }
        vmm_flush_tlb_page(page_addr);
        __atomic_fetch_add(&g_stat_demand_faults, 1, __ATOMIC_RELAXED);
        vmm_mm_unlock(mm);
        pagecache_put_as(as);
        return true;
    }

    /* Case C: Anonymous VMA — shared zero page on read, fresh page on write */
    if (!is_write) {
        u64 zphys = vmm_ensure_zero_page();
        if (!zphys) {
            vmm_mm_unlock(mm);
            return false;
        }
        u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_COW | VMM_FLAG_DONT_FREE;
        if (!(found->prot & PROT_EXEC)) pflags |= VMM_FLAG_NX;
        bool ok = vmm_map_page_noshot_mm(mm, mm->pml4, page_addr, zphys, pflags);
        if (!ok) {
            vmm_mm_unlock(mm);
            return false;
        }
        vmm_flush_tlb_page(page_addr);
        __atomic_fetch_add(&g_stat_zero_faults, 1, __ATOMIC_RELAXED);
        vmm_mm_unlock(mm);
        return true;
    }

    bool relocked = false;
    if (!vmm_cgroup_reserve_locked(mm, 1, &relocked)) {
        vmm_mm_unlock(mm);
        return false;
    }
    if (relocked) {
        if (vmm_virt_to_phys(mm->pml4, page_addr)) {
            vmm_cgroup_unreserve(mm, 1);
            vmm_flush_tlb_page(page_addr);
            vmm_mm_unlock(mm);
            return true;
        }
        found = (vma_t *)find_vma_locked(mm, page_addr);
        if (!found) {
            vmm_cgroup_unreserve(mm, 1);
            vmm_mm_unlock(mm);
            return false;
        }
    }

    bool fail_injected = vmm_fail_inject_hit();
    u64 phys = fail_injected ? 0 : pmm_alloc_page();
    if (!phys && !fail_injected) {
        (void)vmm_swap_out_mm_locked(mm, 16);
        phys = pmm_alloc_page();
    }
    if (!phys && !fail_injected) {
        (void)vmm_swap_out_mm_locked(mm, 64);
        phys = pmm_alloc_page();
    }
    if (!phys) {
        vmm_cgroup_unreserve(mm, 1);
        vmm_mm_unlock(mm);
        return false;
    }
    memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);

    u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER;
    if (found->prot & PROT_WRITE) pflags |= VMM_FLAG_WRITE;
    if (!(found->prot & PROT_EXEC)) pflags |= VMM_FLAG_NX;

    bool ok = vmm_map_page_noshot_mm(mm, mm->pml4, page_addr, phys, pflags);
    if (!ok) {
        vmm_cgroup_unreserve(mm, 1);
        pmm_free_page(phys);
        vmm_mm_unlock(mm);
        return false;
    }
    vmm_account_rss_delta(mm, 1);
    vmm_flush_tlb_page(page_addr);
    __atomic_fetch_add(&g_stat_demand_faults, 1, __ATOMIC_RELAXED);
    vmm_mm_unlock(mm);
    return true;
}

void vmm_get_stats(u64 *zero_faults, u64 *cow_faults, u64 *huge_faults,
                   u64 *stack_grows, u64 *demand_faults) {
    if (zero_faults)   *zero_faults   = __atomic_load_n(&g_stat_zero_faults, __ATOMIC_RELAXED);
    if (cow_faults)    *cow_faults    = __atomic_load_n(&g_stat_cow_faults, __ATOMIC_RELAXED);
    if (huge_faults)   *huge_faults   = __atomic_load_n(&g_stat_huge_faults, __ATOMIC_RELAXED);
    if (stack_grows)   *stack_grows   = __atomic_load_n(&g_stat_stack_grows, __ATOMIC_RELAXED);
    if (demand_faults) *demand_faults = __atomic_load_n(&g_stat_demand_faults, __ATOMIC_RELAXED);
}

/* ---- Phase 9 t6: LA57 (5-level paging) capability/state probe ---- */
void vmm_la57_info(u32 *capable, u32 *active) {
    u32 eax = 7, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    bool cap = (ecx & (1u << 16)) != 0;
    u64 cr4 = read_cr4();
    bool act = (cr4 & (1ULL << 12)) != 0;
    if (capable) *capable = cap ? 1u : 0u;
    if (active) *active = act ? 1u : 0u;
}

int vmm_la57_selftest(u64 *out_info) {
    u32 cap = 0, act = 0;
    vmm_la57_info(&cap, &act);
    u64 *root = vmm_get_kernel_pml4();
    bool aligned = root && (((u64)root & 0xFFFULL) == 0);
    /* Walk current mapping tables for a known kernel address; both 4-level
     * and 5-level boots must resolve via the active top-level root. */
    u64 phys = vmm_virt_to_phys(root, (u64)(uintptr_t)&g_kernel_pml4);
    bool walk_ok = (phys != 0);
    if (out_info) *out_info = ((u64)cap) | ((u64)act << 1) | ((u64)aligned << 2) |
                              ((u64)walk_ok << 3);
    return (aligned && walk_ok) ? 0 : -1;
}

/* ---- Phase 4: Kernel W^X enforcement & zero-RWX audit ---- */
extern char _text_start[];
extern char _text_end[];

void vmm_harden_kernel_wx(void) {
    u64 *pml4 = vmm_get_kernel_pml4();
    if (!pml4) return;
    u64 text_s = (u64)(uintptr_t)_text_start;
    u64 text_e = (u64)(uintptr_t)_text_end;
    bool changed = false;

    u64 fl = spin_lock_irqsave(&g_kernel_vmm_lock);
    for (u64 i4 = 256; i4 < 512; i4++) {
        if (!(pml4[i4] & VMM_FLAG_PRESENT)) continue;
        u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[i4] & 0x000FFFFFFFFFF000ULL);
        for (u64 i3 = 0; i3 < 512; i3++) {
            if (!(pdpt[i3] & VMM_FLAG_PRESENT)) continue;
            if (pdpt[i3] & VMM_FLAG_HUGE) {
                /* 1 GiB leaf mapping: if writable & executable, set NX (never overlaps .text if HHDM) */
                u64 va = (0xFFFFULL << 48) | (i4 << 39) | (i3 << 30);
                if ((pdpt[i3] & VMM_FLAG_WRITE) && !(pdpt[i3] & VMM_FLAG_NX) &&
                    (va + 0x40000000ULL <= text_s || va >= text_e)) {
                    pdpt[i3] |= VMM_FLAG_NX;
                    changed = true;
                }
                continue;
            }
            u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[i3] & 0x000FFFFFFFFFF000ULL);
            for (u64 i2 = 0; i2 < 512; i2++) {
                if (!(pd[i2] & VMM_FLAG_PRESENT)) continue;
                u64 va2 = (0xFFFFULL << 48) | (i4 << 39) | (i3 << 30) | (i2 << 21);
                if (pd[i2] & VMM_FLAG_HUGE) {
                    if ((pd[i2] & VMM_FLAG_WRITE) && !(pd[i2] & VMM_FLAG_NX) &&
                        (va2 + 0x200000ULL <= text_s || va2 >= text_e)) {
                        pd[i2] |= VMM_FLAG_NX;
                        changed = true;
                    }
                    continue;
                }
                u64 *pt = (u64 *)vmm_phys_to_virt(pd[i2] & 0x000FFFFFFFFFF000ULL);
                for (u64 i1 = 0; i1 < 512; i1++) {
                    u64 pte = pt[i1];
                    if (!(pte & VMM_FLAG_PRESENT)) continue;
                    u64 va = va2 | (i1 << 12);
                    if (va >= text_s && va < text_e) {
                        if (pte & VMM_FLAG_WRITE) {
                            pt[i1] = pte & ~VMM_FLAG_WRITE;
                            changed = true;
                        }
                    } else if ((pte & VMM_FLAG_WRITE) && !(pte & VMM_FLAG_NX)) {
                        pt[i1] = pte | VMM_FLAG_NX;
                        changed = true;
                    }
                }
            }
        }
    }
    spin_unlock_irqrestore(&g_kernel_vmm_lock, fl);
    if (changed) vmm_flush_tlb_all();
}

static u64 vmm_count_rwx_half(u64 *pml4, u64 start_i4, u64 end_i4) {
    if (!pml4) return 0;
    u64 rwx = 0;
    for (u64 i4 = start_i4; i4 < end_i4; i4++) {
        if (!(pml4[i4] & VMM_FLAG_PRESENT)) continue;
        u64 *pdpt = (u64 *)vmm_phys_to_virt(pml4[i4] & 0x000FFFFFFFFFF000ULL);
        for (u64 i3 = 0; i3 < 512; i3++) {
            if (!(pdpt[i3] & VMM_FLAG_PRESENT)) continue;
            if (pdpt[i3] & VMM_FLAG_HUGE) {
                if ((pdpt[i3] & VMM_FLAG_WRITE) && !(pdpt[i3] & VMM_FLAG_NX)) rwx++;
                continue;
            }
            u64 *pd = (u64 *)vmm_phys_to_virt(pdpt[i3] & 0x000FFFFFFFFFF000ULL);
            for (u64 i2 = 0; i2 < 512; i2++) {
                if (!(pd[i2] & VMM_FLAG_PRESENT)) continue;
                if (pd[i2] & VMM_FLAG_HUGE) {
                    if ((pd[i2] & VMM_FLAG_WRITE) && !(pd[i2] & VMM_FLAG_NX)) rwx++;
                    continue;
                }
                u64 *pt = (u64 *)vmm_phys_to_virt(pd[i2] & 0x000FFFFFFFFFF000ULL);
                for (u64 i1 = 0; i1 < 512; i1++) {
                    u64 pte = pt[i1];
                    if ((pte & VMM_FLAG_PRESENT) &&
                        (pte & VMM_FLAG_WRITE) && !(pte & VMM_FLAG_NX)) {
                        rwx++;
                    }
                }
            }
        }
    }
    return rwx;
}

void vmm_audit_zero_rwx(u64 *out_kern_rwx, u64 *out_user_rwx) {
    u64 krwx = vmm_count_rwx_half(vmm_get_kernel_pml4(), 256, 512);
    u64 urwx = 0;
    u64 fl = spin_lock_irqsave(&g_mm_list_lock);
    for (mm_struct_t *mm = g_mm_list; mm; mm = mm->list_next) {
        if (mm->pml4) urwx += vmm_count_rwx_half(mm->pml4, 0, 256);
    }
    spin_unlock_irqrestore(&g_mm_list_lock, fl);
    if (out_kern_rwx) *out_kern_rwx = krwx;
    if (out_user_rwx) *out_user_rwx = urwx;
}
