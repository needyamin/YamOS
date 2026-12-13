/* ============================================================================
 * YamKernel — Virtual Memory Manager Implementation
 * v0.4.0: Refcounted mm_struct, 12-bit PCID, Synchronous Cross-CPU TLB Shootdown
 * 4-level page tables (PML4 -> PDPT -> PD -> PT) for x86_64
 * ============================================================================ */

#include "vmm.h"
#include "pmm.h"
#include "heap.h"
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

static u64 g_hhdm_offset = 0;
static u64 g_next_kernel_stack = 0xFFFFE10000000000ULL;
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

#define USER_BRK_DEFAULT 0x400000ULL
#define MMAP_BASE        0x7F0000000000ULL
#define USER_ADDR_MAX    0x00007FFFFFFFFFFFULL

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

static u64 *alloc_page_table(void) {
    u64 phys = pmm_alloc_page();
    if (!phys) return NULL;
    if (heap_phys_contains(phys)) {
        kprintf_color(0xFFFF3333,
                      "[VMM] ALERT: page table at phys 0x%lx is INSIDE the heap\n",
                      (unsigned long)phys);
    }
    u64 *virt = (u64 *)vmm_phys_to_virt(phys);
    memset(virt, 0, PAGE_SIZE);
    return virt;
}

static u64 *get_or_create_table(u64 *table, u64 index, u64 flags) {
    if (table[index] & VMM_FLAG_PRESENT) {
        if (table[index] & (1ULL << 7)) return NULL;
        u64 phys = table[index] & 0x000FFFFFFFFFF000ULL;
        return (u64 *)vmm_phys_to_virt(phys);
    }
    u64 *new_table = alloc_page_table();
    if (!new_table) return NULL;
    u64 phys = vmm_virt_hhdm_to_phys(new_table);
    table[index] = phys | VMM_FLAG_PRESENT | VMM_FLAG_WRITE | flags;
    return new_table;
}

void *vmm_alloc_kernel_stack(usize usable_size) {
    if (usable_size == 0) return NULL;
    usable_size = (usable_size + PAGE_SIZE - 1) & ~(usize)(PAGE_SIZE - 1);

    u64 total = usable_size + 2 * PAGE_SIZE;
    u64 base = __atomic_fetch_add(&g_next_kernel_stack, total, __ATOMIC_RELAXED);
    u64 usable = base + PAGE_SIZE;
    u64 *pml4 = vmm_get_kernel_pml4();

    percpu_preempt_inc();
    while (!spin_trylock(&g_kernel_vmm_lock)) {
        tlb_service_local_if_pending();
        __asm__ volatile ("pause");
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
}

/* ---- Public API ---- */
void vmm_init(u64 hhdm_offset) {
    g_hhdm_offset = hhdm_offset;
    u64 pml4_phys;
    __asm__ volatile("mov %%cr3, %0" : "=r"(pml4_phys));
    g_kernel_pml4 =
        (u64 *)vmm_phys_to_virt(pml4_phys & 0x000FFFFFFFFFF000ULL);

    kprintf_color(0xFF00FF88, "[VMM] Initialized: HHDM offset = 0x%lx pcid=%s\n",
                  hhdm_offset, security_pcid_enabled() ? "enabled" : "off");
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

bool vmm_map_page_noshot(u64 *pml4, u64 virt, u64 phys, u64 flags) {
    u64 *pdpt = get_or_create_table(pml4, pml4_index(virt), flags & VMM_FLAG_USER);
    if (!pdpt) return false;
    u64 *pd = get_or_create_table(pdpt, pdpt_index(virt), flags & VMM_FLAG_USER);
    if (!pd) return false;
    u64 *pt = get_or_create_table(pd, pd_index(virt), flags & VMM_FLAG_USER);
    if (!pt) return false;
    pt[pt_index(virt)] = (phys & 0x000FFFFFFFFFF000ULL) | flags | VMM_FLAG_PRESENT;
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

u64 *vmm_get_kernel_pml4(void) {
    if (g_kernel_pml4) return g_kernel_pml4;
    u64 pml4_phys;
    __asm__ volatile("mov %%cr3, %0" : "=r"(pml4_phys));
    return (u64 *)vmm_phys_to_virt(pml4_phys & 0x000FFFFFFFFFF000ULL);
}

u64 *vmm_create_user_pml4(void) {
    u64 *new_pml4 = alloc_page_table();
    if (!new_pml4) return NULL;
    u64 *kernel_pml4 = vmm_get_kernel_pml4();
    for (int i = 256; i < 512; i++) new_pml4[i] = kernel_pml4[i];
    u64 tramp_phys = vmm_ensure_sigtramp();
    if (tramp_phys) {
        vmm_map_page_noshot(new_pml4, VMM_SIGTRAMP_VADDR, tramp_phys,
                            VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_DONT_FREE);
    }
    return new_pml4;
}

static void release_user_mapping(u64 entry, bool huge) {
    if (!(entry & VMM_FLAG_PRESENT)) return;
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
        kfree(v);
        v = next;
    }
    *head = NULL;
}

static bool clone_vma_list(vma_t **dst_head, const vma_t *src_head) {
    *dst_head = NULL;
    vma_t **tail = dst_head;
    for (const vma_t *v = src_head; v; v = v->next) {
        vma_t *copy = (vma_t *)kmalloc(sizeof(*copy));
        if (!copy) {
            vmm_destroy_vma_list(dst_head);
            return false;
        }
        memcpy(copy, v, sizeof(*copy));
        copy->next = NULL;
        *tail = copy;
        tail = &copy->next;
    }
    return true;
}

mm_struct_t *vmm_mm_create(void) {
    mm_struct_t *mm = (mm_struct_t *)kmalloc(sizeof(mm_struct_t));
    if (!mm) return NULL;
    memset(mm, 0, sizeof(*mm));

    mm->pml4 = vmm_create_user_pml4();
    if (!mm->pml4) {
        kfree(mm);
        return NULL;
    }
    mm->pml4_phys = vmm_virt_hhdm_to_phys(mm->pml4);
    mm->brk_start = USER_BRK_DEFAULT;
    mm->brk_current = USER_BRK_DEFAULT;
    mm->mmap_next = MMAP_BASE;
    mm->mm_users = 1;
    mm->mm_count = 1;
    mm->pcid = alloc_pcid();
    spin_init_ranked(&mm->lock, LOCK_RANK_MM, "mm_struct");
    return mm;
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
    if (mm->pcid != 0) {
        vmm_shootdown_mm_all(mm);
    }
    bool had_vmas = (mm->vma_head != NULL);
    vmm_destroy_vma_list(&mm->vma_head);
    if (mm->pml4) {
        vmm_destroy_user_pml4(mm->pml4);
        mm->pml4 = NULL;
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
static bool fork_pml4_locked(u64 *src_pml4, u64 *new_pml4) {
    for (int i = 0; i < 256; i++) {
        if (!(src_pml4[i] & VMM_FLAG_PRESENT)) continue;
        u64 *src_pdpt = (u64 *)vmm_phys_to_virt(src_pml4[i] & 0x000FFFFFFFFFF000ULL);
        u64 *dst_pdpt = alloc_page_table();
        if (!dst_pdpt) return false;
        new_pml4[i] = vmm_virt_hhdm_to_phys(dst_pdpt) | (src_pml4[i] & 0xFFF);

        for (int j = 0; j < 512; j++) {
            if (!(src_pdpt[j] & VMM_FLAG_PRESENT)) continue;
            u64 *src_pd = (u64 *)vmm_phys_to_virt(src_pdpt[j] & 0x000FFFFFFFFFF000ULL);
            u64 *dst_pd = alloc_page_table();
            if (!dst_pd) return false;
            dst_pdpt[j] = vmm_virt_hhdm_to_phys(dst_pd) | (src_pdpt[j] & 0xFFF);

            for (int k = 0; k < 512; k++) {
                if (!(src_pd[k] & VMM_FLAG_PRESENT)) continue;
                if (src_pd[k] & VMM_FLAG_HUGE) {
                    u64 phys = src_pd[k] & 0x000FFFFFFFE00000ULL;
                    u64 flags = src_pd[k] & 0xFFF;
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
                u64 *dst_pt = alloc_page_table();
                if (!dst_pt) return false;
                dst_pd[k] = vmm_virt_hhdm_to_phys(dst_pt) | (src_pd[k] & 0xFFF);

                for (int l = 0; l < 512; l++) {
                    if (!(src_pt[l] & VMM_FLAG_PRESENT)) continue;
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

u64 *vmm_fork_address_space(u64 *src_pml4) {
    u64 *new_pml4 = vmm_create_user_pml4();
    if (!new_pml4) return NULL;
    if (!fork_pml4_locked(src_pml4, new_pml4)) {
        vmm_destroy_user_pml4(new_pml4);
        return NULL;
    }
    vmm_shootdown_all();
    return new_pml4;
}

mm_struct_t *vmm_mm_fork(mm_struct_t *src_mm) {
    if (!src_mm) return NULL;
    mm_struct_t *dst = vmm_mm_create();
    if (!dst) return NULL;

    vmm_mm_lock(src_mm);
    dst->brk_start = src_mm->brk_start;
    dst->brk_current = src_mm->brk_current;
    dst->mmap_next = src_mm->mmap_next ? src_mm->mmap_next : MMAP_BASE;
    dst->tls_template_vaddr = src_mm->tls_template_vaddr;
    dst->tls_template_filesz = src_mm->tls_template_filesz;
    dst->tls_template_memsz = src_mm->tls_template_memsz;
    dst->tls_template_align = src_mm->tls_template_align;

    bool ok = fork_pml4_locked(src_mm->pml4, dst->pml4) &&
              clone_vma_list(&dst->vma_head, src_mm->vma_head);
    if (ok) {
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
static bool handle_cow_fault_mm_locked(mm_struct_t *mm, u64 fault_addr) {
    u64 *pml4 = mm->pml4;
    u64 page_addr = fault_addr & ~0xFFFULL;
    u64 flags = vmm_get_pte_flags(pml4, page_addr);

    if (!(flags & VMM_FLAG_PRESENT) || !(flags & VMM_FLAG_USER)) return false;

    if (!(flags & VMM_FLAG_COW)) {
        /* Another thread in the same mm already promoted this CoW page before we took mm->lock */
        if (flags & VMM_FLAG_WRITE) {
            vmm_flush_tlb_page(page_addr);
            return true;
        }
        return false;
    }

    u64 old_phys = vmm_virt_to_phys(pml4, page_addr) & ~0xFFFULL;
    if (!old_phys) return false;

    u32 rc = pmm_page_refcount(old_phys);
    if (rc <= 1) {
        u64 new_flags = (flags & ~VMM_FLAG_COW) | VMM_FLAG_WRITE;
        vmm_update_flags_noshot(pml4, page_addr, new_flags);
        vmm_shootdown_mm_page(mm, page_addr);
        return true;
    }

    u64 new_phys = pmm_alloc_page();
    if (!new_phys) return false;

    memcpy(vmm_phys_to_virt(new_phys), vmm_phys_to_virt(old_phys), PAGE_SIZE);

    u64 new_flags = (flags & ~VMM_FLAG_COW) | VMM_FLAG_WRITE;
    vmm_map_page_noshot(pml4, page_addr, new_phys, new_flags);
    vmm_shootdown_mm_page(mm, page_addr);

    /* Release old physical frame ONLY AFTER shootdown across active CPUs */
    pmm_page_unref(old_phys);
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
static bool vma_overlaps_locked(const mm_struct_t *mm, u64 start, u64 end) {
    for (const vma_t *v = mm->vma_head; v; v = v->next) {
        if (v->start < end && start < v->end) return true;
    }
    return false;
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
            kfree(v);
            continue;
        }
        if (start <= v->start && end < v->end) {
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
        tail->start = end;
        tail->next = v->next;
        v->end = start;
        v->next = tail;
        pp = &tail->next;
    }
    return true;
}

static void unmap_range_batched_locked(mm_struct_t *mm, u64 vaddr, usize pages) {
    u64 freed[64];
    for (usize i = 0; i < pages; ) {
        u32 nf = 0;
        u64 batch_start = vaddr + i * PAGE_SIZE;
        while (nf < 64 && i < pages) {
            u64 va = vaddr + i * PAGE_SIZE;
            u64 phys = vmm_virt_to_phys(mm->pml4, va);
            if (phys) {
                u64 fl = vmm_get_pte_flags(mm->pml4, va);
                vmm_unmap_page_noshot(mm->pml4, va);
                if (!(fl & VMM_FLAG_DONT_FREE)) {
                    freed[nf++] = phys & ~0xFFFULL;
                }
            }
            i++;
        }
        if (nf > 0) {
            vmm_shootdown_mm_range(mm, batch_start, vaddr + i * PAGE_SIZE, false);
            for (u32 k = 0; k < nf; k++) {
                pmm_page_unref(freed[k]);
            }
        }
    }
}

void *vmm_mm_mmap(mm_struct_t *mm, void *addr, usize length, u32 prot, u32 flags) {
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

    usize pages = (length + PAGE_SIZE - 1) / PAGE_SIZE;
    usize size  = pages * PAGE_SIZE;

    vma_t *vma = (vma_t *)kmalloc(sizeof(vma_t));
    if (!vma) return MAP_FAILED;
    memset(vma, 0, sizeof(*vma));

    vmm_mm_lock(mm);
    if (mm->mmap_next == 0) mm->mmap_next = MMAP_BASE;

    u64 vaddr = 0;
    if (flags & MAP_FIXED) {
        vaddr = (u64)addr & ~0xFFFULL;
        if (vaddr < PAGE_SIZE || vaddr + size <= vaddr || vaddr + size - 1 > USER_ADDR_MAX ||
            vaddr == VMM_SIGTRAMP_VADDR) {
            vmm_mm_unlock(mm);
            kfree(vma);
            return MAP_FAILED;
        }
        unmap_range_batched_locked(mm, vaddr, pages);
        vma_remove_range_locked(mm, vaddr, vaddr + size);
    } else if (addr != NULL) {
        u64 hint = (u64)addr & ~0xFFFULL;
        if (hint >= PAGE_SIZE && hint + size > hint && hint + size - 1 <= USER_ADDR_MAX &&
            hint + size <= VMM_SIGTRAMP_VADDR && !vma_overlaps_locked(mm, hint, hint + size)) {
            vaddr = hint;
        }
    }

    if (vaddr == 0) {
        vaddr = mm->mmap_next;
        while (vma_overlaps_locked(mm, vaddr, vaddr + size) ||
               (vaddr <= VMM_SIGTRAMP_VADDR && vaddr + size > VMM_SIGTRAMP_VADDR)) {
            vaddr += PAGE_SIZE;
            if (vaddr + size >= VMM_SIGTRAMP_VADDR) {
                vmm_mm_unlock(mm);
                kfree(vma);
                return MAP_FAILED;
            }
        }
        mm->mmap_next = vaddr + size;
    }

    vma->start = vaddr;
    vma->end   = vaddr + size;
    vma->flags = flags;
    vma->prot  = prot;
    vma->file  = NULL;
    vma->next  = mm->vma_head;
    mm->vma_head = vma;

    if (!(flags & MAP_ANONYMOUS)) {
        u64 pflags = VMM_FLAG_PRESENT;
        if (prot != PROT_NONE) pflags |= VMM_FLAG_USER;
        if (prot & PROT_WRITE) pflags |= VMM_FLAG_WRITE;
        if (!(prot & PROT_EXEC)) pflags |= VMM_FLAG_NX;

        for (usize i = 0; i < pages; i++) {
            u64 phys = pmm_alloc_page();
            if (!phys) {
                unmap_range_batched_locked(mm, vaddr, i);
                vma_remove_range_locked(mm, vaddr, vaddr + size);
                vmm_mm_unlock(mm);
                return MAP_FAILED;
            }
            memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
            if (!vmm_map_page_noshot(mm->pml4, vaddr + i * PAGE_SIZE, phys, pflags)) {
                pmm_free_page(phys);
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

void *sys_mmap(void *addr, usize length, u32 prot, u32 flags, int fd, usize offset) {
    (void)fd; (void)offset;
    task_t *t = sched_current();
    if (!t || !t->mm) return MAP_FAILED;
    return vmm_mm_mmap(t->mm, addr, length, prot, flags);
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
    for (usize i = 0; i < pages; i++) {
        u64 va = vaddr + i * PAGE_SIZE;
        u64 old_flags = vmm_get_pte_flags(mm->pml4, va);
        if (!(old_flags & VMM_FLAG_PRESENT)) continue;

        u64 new_flags = VMM_FLAG_PRESENT;
        if (prot != PROT_NONE) new_flags |= VMM_FLAG_USER;
        if ((prot & PROT_WRITE) && !(old_flags & VMM_FLAG_COW)) new_flags |= VMM_FLAG_WRITE;
        if (!(prot & PROT_EXEC)) new_flags |= VMM_FLAG_NX;
        if (old_flags & VMM_FLAG_COW) new_flags |= VMM_FLAG_COW;
        if (old_flags & VMM_FLAG_DONT_FREE) new_flags |= VMM_FLAG_DONT_FREE;

        if (vmm_update_flags_noshot(mm->pml4, va, new_flags)) touched = true;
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
                    suffix->start = hi;
                    suffix->next = v->next;
                    v->next = suffix;
                }
            }
            if (v->start < lo) {
                vma_t *mid = (vma_t *)kmalloc(sizeof(vma_t));
                if (mid) {
                    *mid = *v;
                    mid->start = lo;
                    mid->end = hi;
                    mid->prot = prot;
                    mid->next = v->next;
                    v->end = lo;
                    v->next = mid;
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
                memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);
                if (!vmm_map_page_noshot(mm->pml4, va, phys,
                        VMM_FLAG_PRESENT | VMM_FLAG_WRITE | VMM_FLAG_USER | VMM_FLAG_NX)) {
                    pmm_free_page(phys);
                    u64 cur = mm->brk_current;
                    vmm_mm_unlock(mm);
                    return cur;
                }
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
}

bool vmm_clone_task_vmas(task_t *dst, const task_t *src) {
    if (!dst || !src || !dst->mm || !src->mm) return false;
    return clone_vma_list(&dst->mm->vma_head, src->mm->vma_head);
}

/* ---- Demand Paging ---- */
bool vmm_handle_page_fault(u64 fault_addr, u64 error_code) {
    task_t *t = sched_current();
    if (!t || !t->mm || !t->mm->pml4) return false;
    mm_struct_t *mm = t->mm;

    vmm_mm_lock(mm);

    if ((error_code & 0x03) == 0x03) { /* Present + Write -> CoW or write violation */
        if (handle_cow_fault_mm_locked(mm, fault_addr)) {
            vmm_mm_unlock(mm);
            return true;
        }
        vmm_mm_unlock(mm);
        return false;
    }

    for (vma_t *v = mm->vma_head; v; v = v->next) {
        if (fault_addr >= v->start && fault_addr < v->end) {
            if (v->prot == PROT_NONE) {
                vmm_mm_unlock(mm);
                return false;
            }
            if ((error_code & 0x02) && !(v->prot & PROT_WRITE)) {
                vmm_mm_unlock(mm);
                return false;
            }
            if ((error_code & 0x10) && !(v->prot & PROT_EXEC)) {
                vmm_mm_unlock(mm);
                return false;
            }

            u64 page_addr = fault_addr & ~0xFFFULL;
            if (vmm_virt_to_phys(mm->pml4, page_addr)) {
                /* Another thread mapped this page while we waited on mm->lock */
                vmm_flush_tlb_page(page_addr);
                vmm_mm_unlock(mm);
                return true;
            }

            u64 phys = pmm_alloc_page();
            if (!phys) {
                vmm_mm_unlock(mm);
                return false;
            }
            memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);

            u64 pflags = VMM_FLAG_PRESENT | VMM_FLAG_USER;
            if (v->prot & PROT_WRITE) pflags |= VMM_FLAG_WRITE;
            if (!(v->prot & PROT_EXEC)) pflags |= VMM_FLAG_NX;

            bool ok = vmm_map_page_noshot(mm->pml4, page_addr, phys, pflags);
            if (!ok) {
                pmm_free_page(phys);
                vmm_mm_unlock(mm);
                return false;
            }
            vmm_flush_tlb_page(page_addr);
            vmm_mm_unlock(mm);
            return true;
        }
    }

    vmm_mm_unlock(mm);
    return false;
}
