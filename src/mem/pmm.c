/* ============================================================================
 * YamKernel — Physical Memory Manager (Sparse 2 MiB vmemmap + Buddy + PCP)
 * Phase 4:
 *   - Sparse 2 MiB-mapped vmemmap supporting up to 64 TiB physical RAM (4-level)
 *   - Order-0..order-11 (4 KiB .. 8 MiB) per-zone binary buddy allocator
 *   - Lockless Per-CPU Page-Frame Caches (PCP) for order-0 and order-2 fast path
 *   - O(1) pfn_to_page(pfn) arithmetic with zero .bss wasted on memory holes
 * ============================================================================ */

#include "pmm.h"
#include "vmm.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../cpu/percpu.h"
#include "../cpu/smp.h"
#include "../cpu/acpi.h"
#include <limine.h>

#define MAX_PMM_CPUS 256

/* ---- Sparse vmemmap state ---- */
/* 64 TiB / 128 MiB per section = 524,288 sections -> 8,192 u64 words (64 KiB) */
static u64 vmemmap_bitmap[VMEMMAP_MAX_SECTIONS / 64];
static u64 vmemmap_mapped_2m_count = 0;
static u64 vmemmap_mapped_4k_count = 0;
static u64 max_pfn_seen = 0;

/* ---- Zone & Buddy state ---- */
typedef struct {
    page_t *head;
    u64     nr_free;
} free_area_t;

static mem_zone_t zones[ZONE_COUNT];
static free_area_t free_areas[ZONE_COUNT][BUDDY_MAX_ORDER + 1];
static spinlock_t zone_locks[ZONE_COUNT] = {
    SPINLOCK_NAMED_INIT(LOCK_RANK_PMM, "pmm_dma"),
    SPINLOCK_NAMED_INIT(LOCK_RANK_PMM, "pmm_dma32"),
    SPINLOCK_NAMED_INIT(LOCK_RANK_PMM, "pmm_normal"),
};

static u64 total_mem = 0;
static u64 hhdm_off = 0;

/* ---- Per-CPU Page-Frame Caches (PCP) ---- */
/* Order-0 (4 KiB) and Order-2 (16 KiB) per-CPU caches for ZONE_DMA32 & ZONE_NORMAL */
#define PCP_O0_HIGH  128u
#define PCP_O0_BATCH  32u
#define PCP_O2_HIGH   32u
#define PCP_O2_BATCH   8u

typedef struct {
    page_t       *head;
    volatile u32  count;
    u32           _pad;
} pcp_bucket_t;

typedef struct {
    pcp_bucket_t o0[ZONE_COUNT];
    pcp_bucket_t o2[ZONE_COUNT];
    u64          fast_allocs;
    u64          fast_frees;
    u64          buddy_fallbacks;
    u64          _pad[1];
} __attribute__((aligned(64))) pcp_cpu_t;

static pcp_cpu_t g_pcp[MAX_PMM_CPUS];

/* ---- Memory pressure & reclaim callbacks ---- */
static mem_pressure_cb_t pressure_cbs[MAX_PRESSURE_CBS];
static u32 pressure_cb_count = 0;
static pmm_reclaim_cb_t g_reclaim_cb = NULL;

/* ---- Helpers ---- */
static inline u64 phys_to_pfn(u64 phys) { return phys >> PAGE_SHIFT; }
static inline u64 pfn_to_phys(u64 pfn)  { return pfn << PAGE_SHIFT; }

static inline mem_zone_type_t phys_to_zone(u64 phys) {
    if (phys < ZONE_DMA_LIMIT)   return ZONE_DMA;
    if (phys < ZONE_DMA32_LIMIT) return ZONE_DMA32;
    return ZONE_NORMAL;
}

static inline u64 irq_save_disable(void) {
    u64 flags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

static inline void irq_restore(u64 flags) {
    if (flags & 0x200ULL) __asm__ volatile ("sti" ::: "memory");
}

static inline u32 pmm_cpu_id(void) {
    u32 cpu = percpu_is_ready() ? percpu_current_id() : 0;
    return (cpu < MAX_PMM_CPUS) ? cpu : 0;
}

bool pmm_pfn_valid(u64 pfn) {
    if (pfn >= VMEMMAP_MAX_PFN) return false;
    u64 sec = pfn >> VMEMMAP_SECTION_SHIFT;
    return (vmemmap_bitmap[sec >> 6] & (1ULL << (sec & 63u))) != 0;
}

static inline void vmemmap_mark_section(u64 sec, bool present) {
    if (sec >= VMEMMAP_MAX_SECTIONS) return;
    if (present) {
        __atomic_fetch_or(&vmemmap_bitmap[sec >> 6], 1ULL << (sec & 63u), __ATOMIC_RELEASE);
    } else {
        __atomic_fetch_and(&vmemmap_bitmap[sec >> 6], ~(1ULL << (sec & 63u)), __ATOMIC_RELEASE);
    }
}

/* ---- Early boot physical region tracker (for bootstrapping vmemmap) ---- */
#define MAX_EARLY_REGIONS 256
typedef struct {
    u64 base;
    u64 end;
} early_region_t;

static early_region_t g_early_usable[MAX_EARLY_REGIONS];
static u32 g_early_usable_count = 0;

static void early_add_usable(u64 base, u64 end) {
    base = (base + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    end  = end & ~(PAGE_SIZE - 1);
    if (end <= base || (end - base) < PAGE_SIZE) return;
    if (base >= VMEMMAP_MAX_PHYS) return;
    if (end > VMEMMAP_MAX_PHYS) end = VMEMMAP_MAX_PHYS;
    if (g_early_usable_count < MAX_EARLY_REGIONS) {
        g_early_usable[g_early_usable_count].base = base;
        g_early_usable[g_early_usable_count].end  = end;
        g_early_usable_count++;
    }
}

static u64 early_alloc_4k(void) {
    /* Prefer >= ZONE_DMA_LIMIT first so ZONE_DMA stays intact */
    for (int pass = 0; pass < 2; pass++) {
        for (int i = (int)g_early_usable_count - 1; i >= 0; i--) {
            early_region_t *r = &g_early_usable[i];
            if (r->end - r->base < PAGE_SIZE) continue;
            if (pass == 0 && r->end <= ZONE_DMA_LIMIT) continue;
            r->end -= PAGE_SIZE;
            return r->end;
        }
    }
    return 0;
}

static u64 early_alloc_2m(void) {
    const u64 sz2m = HUGE_PAGE_SIZE;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = (int)g_early_usable_count - 1; i >= 0; i--) {
            early_region_t *r = &g_early_usable[i];
            if (r->end - r->base < sz2m) continue;
            if (pass == 0 && r->end <= ZONE_DMA_LIMIT) continue;
            u64 top_aligned = r->end & ~(sz2m - 1);
            if (top_aligned < sz2m) continue;
            u64 cand = top_aligned - sz2m;
            if (cand < r->base) continue;
            u64 old_end = r->end;
            r->end = cand;
            if (old_end > top_aligned && (old_end - top_aligned) >= PAGE_SIZE) {
                early_add_usable(top_aligned, old_end);
            }
            return cand;
        }
    }
    return 0;
}

static u64 *early_get_or_create_table(u64 *table, u64 idx) {
    if (table[idx] & VMM_FLAG_PRESENT) {
        if (table[idx] & VMM_FLAG_HUGE) return NULL;
        return (u64 *)vmm_phys_to_virt(table[idx] & 0x000FFFFFFFFFF000ULL);
    }
    u64 phys = early_alloc_4k();
    if (!phys) return NULL;
    u64 *virt = (u64 *)vmm_phys_to_virt(phys);
    memset(virt, 0, PAGE_SIZE);
    table[idx] = phys | VMM_FLAG_PRESENT | VMM_FLAG_WRITE;
    return virt;
}

static void vmemmap_init_section_descriptors(u64 sec) {
    u64 start_pfn = sec << VMEMMAP_SECTION_SHIFT;
    page_t *pg = pfn_to_page(start_pfn);
    memset(pg, 0, VMEMMAP_SECTION_PAGES * sizeof(page_t));
    for (u64 i = 0; i < VMEMMAP_SECTION_PAGES; i++) {
        u64 pfn = start_pfn + i;
        pg[i].flags = PAGE_FLAG_RESERVED;
        pg[i].zone  = (u16)phys_to_zone(pfn_to_phys(pfn));
        pg[i].lru_state = PAGE_LRU_NONE;
    }
    if (start_pfn + VMEMMAP_SECTION_PAGES - 1 > max_pfn_seen) {
        max_pfn_seen = start_pfn + VMEMMAP_SECTION_PAGES - 1;
    }
    vmemmap_mark_section(sec, true);
}

static bool vmemmap_map_section_early(u64 *kpml4, u64 sec) {
    if (sec >= VMEMMAP_MAX_SECTIONS) return false;
    if (vmemmap_bitmap[sec >> 6] & (1ULL << (sec & 63u))) return true;

    u64 va = VMEMMAP_BASE + (sec << HUGE_PAGE_SHIFT);
    u64 pml4_i = (va >> 39) & 0x1FFu;
    u64 pdpt_i = (va >> 30) & 0x1FFu;
    u64 pd_i   = (va >> 21) & 0x1FFu;

    u64 *pdpt = early_get_or_create_table(kpml4, pml4_i);
    if (!pdpt) return false;
    u64 *pd = early_get_or_create_table(pdpt, pdpt_i);
    if (!pd) return false;

    if (!(pd[pd_i] & VMM_FLAG_PRESENT)) {
        u64 phys_2m = early_alloc_2m();
        if (phys_2m) {
            pd[pd_i] = (phys_2m & 0x000FFFFFFFE00000ULL) |
                       VMM_FLAG_PRESENT | VMM_FLAG_WRITE |
                       VMM_FLAG_HUGE | VMM_FLAG_GLOBAL | VMM_FLAG_NX;
            vmemmap_mapped_2m_count++;
        } else {
            u64 pt_phys = early_alloc_4k();
            if (!pt_phys) return false;
            u64 *pt = (u64 *)vmm_phys_to_virt(pt_phys);
            memset(pt, 0, PAGE_SIZE);
            pd[pd_i] = pt_phys | VMM_FLAG_PRESENT | VMM_FLAG_WRITE;
            for (u64 k = 0; k < 512; k++) {
                u64 p4k = early_alloc_4k();
                if (!p4k) return false;
                pt[k] = p4k | VMM_FLAG_PRESENT | VMM_FLAG_WRITE | VMM_FLAG_GLOBAL | VMM_FLAG_NX;
                vmemmap_mapped_4k_count++;
            }
        }
    }

    vmemmap_init_section_descriptors(sec);
    return true;
}

static void vmemmap_map_range_early(u64 *kpml4, u64 base, u64 length) {
    if (length == 0 || base >= VMEMMAP_MAX_PHYS) return;
    u64 end = base + length;
    if (end < base || end > VMEMMAP_MAX_PHYS) end = VMEMMAP_MAX_PHYS;

    u64 first_sec = (base >> PAGE_SHIFT) >> VMEMMAP_SECTION_SHIFT;
    u64 last_sec  = ((end - 1) >> PAGE_SHIFT) >> VMEMMAP_SECTION_SHIFT;
    for (u64 sec = first_sec; sec <= last_sec; sec++) {
        (void)vmemmap_map_section_early(kpml4, sec);
    }
}

/* ---- Binary Buddy List Operations (caller holds zone_locks[z]) ---- */

static inline void buddy_list_push(mem_zone_type_t z, u8 order, page_t *pg) {
    free_area_t *fa = &free_areas[z][order];
    pg->order = order;
    pg->lru_state = PAGE_LRU_BUDDY;
    pg->lru_prev = NULL;
    pg->lru_next = fa->head;
    if (fa->head) fa->head->lru_prev = pg;
    fa->head = pg;
    fa->nr_free++;
}

static inline void buddy_list_remove(mem_zone_type_t z, u8 order, page_t *pg) {
    free_area_t *fa = &free_areas[z][order];
    if (pg->lru_prev) pg->lru_prev->lru_next = pg->lru_next;
    else fa->head = pg->lru_next;
    if (pg->lru_next) pg->lru_next->lru_prev = pg->lru_prev;
    pg->lru_next = NULL;
    pg->lru_prev = NULL;
    pg->lru_state = PAGE_LRU_NONE;
    if (fa->nr_free > 0) fa->nr_free--;
}

static inline page_t *buddy_list_pop(mem_zone_type_t z, u8 order) {
    free_area_t *fa = &free_areas[z][order];
    page_t *pg = fa->head;
    if (!pg) return NULL;
    buddy_list_remove(z, order, pg);
    return pg;
}

static page_t *buddy_alloc_locked(mem_zone_type_t z, u8 order) {
    if (order > BUDDY_MAX_ORDER) return NULL;
    for (u8 cur = order; cur <= BUDDY_MAX_ORDER; cur++) {
        page_t *pg = buddy_list_pop(z, cur);
        if (!pg) continue;

        u64 pfn = page_to_pfn(pg);
        while (cur > order) {
            cur--;
            u64 buddy_pfn = pfn + (1ULL << cur);
            page_t *buddy = pfn_to_page(buddy_pfn);
            buddy->flags = 0;
            buddy->refcount = 0;
            buddy->zone = (u16)z;
            buddy_list_push(z, cur, buddy);
        }

        u64 npages = 1ULL << order;
        if (zones[z].buddy_free_pages >= npages) {
            zones[z].buddy_free_pages -= npages;
        } else {
            zones[z].buddy_free_pages = 0;
        }
        zones[z].alloc_count++;

        pg->lru_state = PAGE_LRU_NONE;
        pg->lru_next = NULL;
        pg->lru_prev = NULL;
        pg->order = order;
        pg->flags = (order > 0) ? PAGE_FLAG_COMPOUND : 0;
        pg->owner = 0;
        pg->mapping = NULL;
        pg->index = 0;
        pg->mapcount = 0;
        __atomic_store_n(&pg->refcount, 1, __ATOMIC_RELEASE);

        for (u64 k = 1; k < npages; k++) {
            page_t *tp = pfn_to_page(pfn + k);
            tp->lru_state = PAGE_LRU_NONE;
            tp->lru_next = NULL;
            tp->lru_prev = NULL;
            tp->order = 0;
            tp->flags = 0;
            tp->owner = 0;
            tp->mapping = NULL;
            __atomic_store_n(&tp->refcount, 0, __ATOMIC_RELEASE);
        }
        return pg;
    }
    return NULL;
}

static void buddy_free_locked(mem_zone_type_t z, page_t *pg, u8 order) {
    u64 pfn = page_to_pfn(pg);
    u64 npages = 1ULL << order;

    for (u64 k = 0; k < npages; k++) {
        page_t *p = pfn_to_page(pfn + k);
        __atomic_store_n(&p->refcount, 0, __ATOMIC_RELEASE);
        p->flags = 0;
        p->order = 0;
        p->lru_state = PAGE_LRU_NONE;
        p->lru_next = NULL;
        p->lru_prev = NULL;
        p->owner = 0;
        p->mapping = NULL;
        p->index = 0;
        p->mapcount = 0;
    }
    zones[z].buddy_free_pages += npages;

    while (order < BUDDY_MAX_ORDER) {
        u64 buddy_pfn = pfn ^ (1ULL << order);
        if (!pmm_pfn_valid(buddy_pfn)) break;
        page_t *buddy = pfn_to_page(buddy_pfn);
        if (buddy->lru_state != PAGE_LRU_BUDDY ||
            buddy->order != order ||
            buddy->zone != (u16)z) {
            break;
        }
        buddy_list_remove(z, order, buddy);
        if (buddy_pfn < pfn) pfn = buddy_pfn;
        order++;
    }

    page_t *head = pfn_to_page(pfn);
    buddy_list_push(z, order, head);
}

static void buddy_add_usable_subrange(u64 base, u64 end) {
    mem_zone_type_t z = phys_to_zone(base);
    u64 cur = base;
    while (cur + PAGE_SIZE <= end) {
        u64 pfn = phys_to_pfn(cur);
        u64 avail_pages = (end - cur) >> PAGE_SHIFT;
        u8 order = 0;
        while (order < BUDDY_MAX_ORDER) {
            u8 next_o = (u8)(order + 1);
            u64 next_pages = 1ULL << next_o;
            if (next_pages > avail_pages) break;
            if ((pfn & (next_pages - 1)) != 0) break;
            order = next_o;
        }

        u64 npages = 1ULL << order;
        zones[z].total_pages += npages;
        total_mem += (npages << PAGE_SHIFT);

        page_t *pg = pfn_to_page(pfn);
        buddy_free_locked(z, pg, order);
        cur += (npages << PAGE_SHIFT);
    }
}

/* ---- Zone watermark & pressure helpers ---- */

static void zone_update_watermarks(mem_zone_t *z) {
    z->watermark.min  = z->total_pages / 64;
    z->watermark.low  = z->total_pages / 32;
    z->watermark.high = z->total_pages / 16;
    if (z->total_pages > 0) {
        if (z->watermark.min < 4)   z->watermark.min  = 4;
        if (z->watermark.low < 8)   z->watermark.low  = 8;
        if (z->watermark.high < 16) z->watermark.high = 16;
    }
}

static u64 zone_pcp_free_pages(mem_zone_type_t z) {
    u64 sum = 0;
    for (u32 c = 0; c < MAX_PMM_CPUS; c++) {
        sum += (u64)__atomic_load_n(&g_pcp[c].o0[z].count, __ATOMIC_RELAXED);
        sum += (u64)__atomic_load_n(&g_pcp[c].o2[z].count, __ATOMIC_RELAXED) * 4ULL;
    }
    return sum;
}

static u64 zone_total_free_pages(mem_zone_type_t z) {
    return __atomic_load_n(&zones[z].buddy_free_pages, __ATOMIC_RELAXED) +
           zone_pcp_free_pages(z);
}

static void check_pressure(mem_zone_type_t zone_type) {
    mem_zone_t *z = &zones[zone_type];
    u64 fp = zone_total_free_pages(zone_type);
    if (z->total_pages > 0 && fp <= z->watermark.low) {
        for (u32 i = 0; i < pressure_cb_count; i++) {
            if (pressure_cbs[i]) {
                pressure_cbs[i](zone_type, fp);
            }
        }
    }
}

/* ---- Per-CPU Page Cache (PCP) Fast-Path Refill & Drain ---- */

static bool pcp_refill_o0(u32 cpu, mem_zone_type_t z) {
    pcp_bucket_t *b = &g_pcp[cpu].o0[z];
    u64 f = spin_lock_irqsave(&zone_locks[z]);
    u32 got = 0;
    while (got < PCP_O0_BATCH) {
        page_t *pg = buddy_alloc_locked(z, 0);
        if (!pg) break;
        /* Reset to PCP-cached free state (refcount=0, lru_state=PCP) */
        __atomic_store_n(&pg->refcount, 0, __ATOMIC_RELEASE);
        pg->flags = 0;
        pg->lru_state = PAGE_LRU_PCP;
        pg->lru_next = b->head;
        pg->lru_prev = NULL;
        b->head = pg;
        got++;
    }
    if (zones[z].alloc_count >= got) zones[z].alloc_count -= got;
    spin_unlock_irqrestore(&zone_locks[z], f);
    b->count += got;
    __atomic_fetch_add(&g_pcp[cpu].buddy_fallbacks, 1, __ATOMIC_RELAXED);
    return got > 0;
}

static void pcp_drain_o0(u32 cpu, mem_zone_type_t z, u32 target_drain) {
    pcp_bucket_t *b = &g_pcp[cpu].o0[z];
    if (b->count == 0) return;

    u64 f = spin_lock_irqsave(&zone_locks[z]);
    u32 drained = 0;
    while (b->head && drained < target_drain) {
        page_t *pg = b->head;
        b->head = pg->lru_next;
        b->count--;
        buddy_free_locked(z, pg, 0);
        drained++;
    }
    spin_unlock_irqrestore(&zone_locks[z], f);
}

static bool pcp_refill_o2(u32 cpu, mem_zone_type_t z) {
    pcp_bucket_t *b = &g_pcp[cpu].o2[z];
    u64 f = spin_lock_irqsave(&zone_locks[z]);
    u32 got = 0;
    while (got < PCP_O2_BATCH) {
        page_t *pg = buddy_alloc_locked(z, 2);
        if (!pg) break;
        __atomic_store_n(&pg->refcount, 0, __ATOMIC_RELEASE);
        pg->flags = 0;
        pg->order = 2;
        pg->lru_state = PAGE_LRU_PCP;
        pg->lru_next = b->head;
        pg->lru_prev = NULL;
        b->head = pg;
        got++;
    }
    if (zones[z].alloc_count >= got) zones[z].alloc_count -= got;
    spin_unlock_irqrestore(&zone_locks[z], f);
    b->count += got;
    __atomic_fetch_add(&g_pcp[cpu].buddy_fallbacks, 1, __ATOMIC_RELAXED);
    return got > 0;
}

static void pcp_drain_o2(u32 cpu, mem_zone_type_t z, u32 target_drain) {
    pcp_bucket_t *b = &g_pcp[cpu].o2[z];
    if (b->count == 0) return;

    u64 f = spin_lock_irqsave(&zone_locks[z]);
    u32 drained = 0;
    while (b->head && drained < target_drain) {
        page_t *pg = b->head;
        b->head = pg->lru_next;
        b->count--;
        buddy_free_locked(z, pg, 2);
        drained++;
    }
    spin_unlock_irqrestore(&zone_locks[z], f);
}

void pmm_drain_all_pcp(void) {
    u64 irq = irq_save_disable();
    u32 cpu = pmm_cpu_id();
    for (int z = ZONE_DMA32; z < ZONE_COUNT; z++) {
        pcp_drain_o0(cpu, (mem_zone_type_t)z, g_pcp[cpu].o0[z].count);
        pcp_drain_o2(cpu, (mem_zone_type_t)z, g_pcp[cpu].o2[z].count);
    }
    irq_restore(irq);
}

/* ---- Public Initialization ---- */

void pmm_init(void *memmap_response, u64 hhdm_offset) {
    hhdm_off = hhdm_offset;
    memset(vmemmap_bitmap, 0, sizeof(vmemmap_bitmap));
    memset(zones, 0, sizeof(zones));
    memset(free_areas, 0, sizeof(free_areas));
    memset(g_pcp, 0, sizeof(g_pcp));
    memset(g_early_usable, 0, sizeof(g_early_usable));
    g_early_usable_count = 0;
    vmemmap_mapped_2m_count = 0;
    vmemmap_mapped_4k_count = 0;
    total_mem = 0;
    max_pfn_seen = 0;

    zones[ZONE_DMA].type   = ZONE_DMA;
    zones[ZONE_DMA].start  = 0;
    zones[ZONE_DMA].end    = ZONE_DMA_LIMIT;

    zones[ZONE_DMA32].type  = ZONE_DMA32;
    zones[ZONE_DMA32].start = ZONE_DMA_LIMIT;
    zones[ZONE_DMA32].end   = ZONE_DMA32_LIMIT;

    zones[ZONE_NORMAL].type  = ZONE_NORMAL;
    zones[ZONE_NORMAL].start = ZONE_DMA32_LIMIT;
    zones[ZONE_NORMAL].end   = VMEMMAP_MAX_PHYS;

    struct limine_memmap_response *mmap = (struct limine_memmap_response *)memmap_response;
    u64 *kpml4 = vmm_get_kernel_pml4();

    kprintf_color(0xFF00DDFF, "[PMM] Sparse vmemmap + 32-bit Buddy + PCP initializing...\n");
    kprintf("[PMM] Memory map entries: %lu (VMEMMAP_BASE=0x%lx)\n",
            mmap->entry_count, VMEMMAP_BASE);

    /* Pass 1: Gather usable physical regions */
    for (u64 i = 0; i < mmap->entry_count; i++) {
        struct limine_memmap_entry *entry = mmap->entries[i];
        const char *type_str = "Unknown";
        switch (entry->type) {
            case LIMINE_MEMMAP_USABLE:                 type_str = "Usable"; break;
            case LIMINE_MEMMAP_RESERVED:               type_str = "Reserved"; break;
            case LIMINE_MEMMAP_ACPI_RECLAIMABLE:       type_str = "ACPI Reclaimable"; break;
            case LIMINE_MEMMAP_BOOTLOADER_RECLAIMABLE: type_str = "Bootloader Reclaimable"; break;
            case LIMINE_MEMMAP_KERNEL_AND_MODULES:     type_str = "Kernel"; break;
            case LIMINE_MEMMAP_FRAMEBUFFER:            type_str = "Framebuffer"; break;
            default: break;
        }
        kprintf("  [%lu] 0x%lx - 0x%lx (%lu KB) %s\n",
                i, entry->base, entry->base + entry->length,
                entry->length / 1024, type_str);

        if (entry->type == LIMINE_MEMMAP_USABLE) {
            early_add_usable(entry->base, entry->base + entry->length);
        }
    }

    /* Pre-populate PML4 entries for the entire 64 TiB vmemmap aperture (416..417)
     * so every user process PML4 cloned later shares identical top-level tables. */
    for (u64 pml4_i = 416; pml4_i <= 417; pml4_i++) {
        (void)early_get_or_create_table(kpml4, pml4_i);
    }

    /* Pass 2: Map sparse 2 MiB vmemmap pages only for populated memmap ranges */
    for (u64 i = 0; i < mmap->entry_count; i++) {
        struct limine_memmap_entry *entry = mmap->entries[i];
        /* Skip giant (> 1 GiB) non-RAM firmware/PCI holes above 4 GiB */
        if (entry->type != LIMINE_MEMMAP_USABLE &&
            entry->base >= ZONE_DMA32_LIMIT &&
            entry->length > (1ULL << 30)) {
            continue;
        }
        vmemmap_map_range_early(kpml4, entry->base, entry->length);
    }
    vmm_flush_tlb_all();

    /* Pass 3: Hand remaining usable regions (split at zone boundaries) to buddy */
    for (u32 i = 0; i < g_early_usable_count; i++) {
        u64 base = (g_early_usable[i].base + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
        u64 end  = g_early_usable[i].end & ~(PAGE_SIZE - 1);
        if (end <= base || (end - base) < PAGE_SIZE) continue;

        static const u64 bounds[2] = { ZONE_DMA_LIMIT, ZONE_DMA32_LIMIT };
        u64 cur = base;
        for (u32 b = 0; b < 2 && cur < end; b++) {
            if (cur < bounds[b] && end > bounds[b]) {
                buddy_add_usable_subrange(cur, bounds[b]);
                cur = bounds[b];
            }
        }
        if (cur < end) {
            buddy_add_usable_subrange(cur, end);
        }
    }

    for (int z = 0; z < ZONE_COUNT; z++) {
        zones[z].free_pages = zones[z].buddy_free_pages;
        zone_update_watermarks(&zones[z]);
    }

    kprintf_color(0xFF00FF88, "[PMM] Total usable: %lu MB (%lu pages), sparse vmemmap=%lu KB (%lu x 2MiB)\n",
                  total_mem / (1024 * 1024), total_mem / PAGE_SIZE,
                  pmm_vmemmap_mapped_bytes() / 1024, vmemmap_mapped_2m_count);
    kprintf_color(0xFF00DDFF, "[PMM] Zones:\n");
    for (int z = 0; z < ZONE_COUNT; z++) {
        const char *zn[] = { "DMA", "DMA32", "Normal" };
        kprintf("  [%s] %lu pages total, %lu free | WM min=%lu low=%lu high=%lu\n",
                zn[z], zones[z].total_pages, zones[z].free_pages,
                zones[z].watermark.min, zones[z].watermark.low, zones[z].watermark.high);
    }
    kprintf_color(0xFF00FF88, "[PMM] Sparse vmemmap ready: max PFN = %lu (64 TiB cap)\n",
                  max_pfn_seen);
}

/* ---- Core Allocation Paths ---- */

static u64 pmm_alloc_fast_o0(mem_zone_type_t z) {
    u64 irq = irq_save_disable();
    u32 cpu = pmm_cpu_id();
    pcp_bucket_t *b = &g_pcp[cpu].o0[z];
    if (b->count == 0) {
        irq_restore(irq);
        if (!pcp_refill_o0(cpu, z)) return 0;
        irq = irq_save_disable();
        cpu = pmm_cpu_id();
        b = &g_pcp[cpu].o0[z];
        if (b->count == 0) {
            irq_restore(irq);
            return 0;
        }
    }
    page_t *pg = b->head;
    b->head = pg->lru_next;
    b->count--;
    g_pcp[cpu].fast_allocs++;
    irq_restore(irq);

    pg->lru_state = PAGE_LRU_NONE;
    pg->lru_next = NULL;
    pg->lru_prev = NULL;
    pg->order = 0;
    pg->flags = 0;
    pg->owner = 0;
    pg->mapping = NULL;
    pg->index = 0;
    pg->mapcount = 0;
    __atomic_store_n(&pg->refcount, 1, __ATOMIC_RELEASE);
    return page_to_phys(pg);
}

static u64 pmm_alloc_fast_o2(mem_zone_type_t z) {
    u64 irq = irq_save_disable();
    u32 cpu = pmm_cpu_id();
    pcp_bucket_t *b = &g_pcp[cpu].o2[z];
    if (b->count == 0) {
        irq_restore(irq);
        if (!pcp_refill_o2(cpu, z)) return 0;
        irq = irq_save_disable();
        cpu = pmm_cpu_id();
        b = &g_pcp[cpu].o2[z];
        if (b->count == 0) {
            irq_restore(irq);
            return 0;
        }
    }
    page_t *pg = b->head;
    b->head = pg->lru_next;
    b->count--;
    g_pcp[cpu].fast_allocs++;
    irq_restore(irq);

    u64 pfn = page_to_pfn(pg);
    pg->lru_state = PAGE_LRU_NONE;
    pg->lru_next = NULL;
    pg->lru_prev = NULL;
    pg->order = 2;
    pg->flags = PAGE_FLAG_COMPOUND;
    pg->owner = 0;
    pg->mapping = NULL;
    pg->index = 0;
    pg->mapcount = 0;
    __atomic_store_n(&pg->refcount, 1, __ATOMIC_RELEASE);
    for (u64 k = 1; k < 4; k++) {
        page_t *tp = pfn_to_page(pfn + k);
        tp->lru_state = PAGE_LRU_NONE;
        tp->lru_next = NULL;
        tp->lru_prev = NULL;
        tp->order = 0;
        tp->flags = 0;
        tp->owner = 0;
        tp->mapping = NULL;
        __atomic_store_n(&tp->refcount, 0, __ATOMIC_RELEASE);
    }
    return page_to_phys(pg);
}

static u64 pmm_alloc_order_from_zone(mem_zone_type_t z, u8 order) {
    if (order == 0 && (z == ZONE_DMA32 || z == ZONE_NORMAL)) {
        return pmm_alloc_fast_o0(z);
    }
    if (order == 2 && (z == ZONE_DMA32 || z == ZONE_NORMAL)) {
        return pmm_alloc_fast_o2(z);
    }
    u64 f = spin_lock_irqsave(&zone_locks[z]);
    page_t *pg = buddy_alloc_locked(z, order);
    spin_unlock_irqrestore(&zone_locks[z], f);
    return pg ? page_to_phys(pg) : 0;
}

extern u32 acpi_numa_node_for_phys(u64 phys);

/* Phase 9 t6: allocate an order-0 page whose SRAT range belongs to `node`. */
static page_t *buddy_alloc_node_order0_locked(mem_zone_type_t z, u32 node) {
    for (u8 cur = 0; cur <= BUDDY_MAX_ORDER; cur++) {
        page_t *pg = free_areas[z][cur].head;
        while (pg) {
            if (acpi_numa_node_for_phys(page_to_phys(pg)) == node) {
                buddy_list_remove(z, cur, pg);
                u64 pfn = page_to_pfn(pg);
                u8 c = cur;
                while (c > 0) {
                    c--;
                    u64 buddy_pfn = pfn + (1ULL << c);
                    page_t *buddy = pfn_to_page(buddy_pfn);
                    buddy->flags = 0;
                    buddy->refcount = 0;
                    buddy->zone = (u16)z;
                    buddy_list_push(z, c, buddy);
                }
                if (zones[z].buddy_free_pages >= 1) zones[z].buddy_free_pages--;
                zones[z].alloc_count++;
                pg->lru_state = PAGE_LRU_NONE;
                pg->lru_next = NULL;
                pg->lru_prev = NULL;
                pg->order = 0;
                pg->flags = 0;
                pg->owner = 0;
                pg->mapping = NULL;
                pg->index = 0;
                pg->mapcount = 0;
                __atomic_store_n(&pg->refcount, 1, __ATOMIC_RELEASE);
                return pg;
            }
            pg = pg->lru_next;
        }
    }
    return NULL;
}

u64 pmm_alloc_page_numa(u32 node, u64 *out_node) {
    static const mem_zone_type_t order[ZONE_COUNT] = { ZONE_NORMAL, ZONE_DMA32, ZONE_DMA };
    for (int i = 0; i < ZONE_COUNT; i++) {
        mem_zone_type_t z = order[i];
        if (zones[z].total_pages == 0) continue;
        u64 f = spin_lock_irqsave(&zone_locks[z]);
        page_t *pg = buddy_alloc_node_order0_locked(z, node);
        spin_unlock_irqrestore(&zone_locks[z], f);
        if (pg) {
            u64 phys = page_to_phys(pg);
            if (out_node) *out_node = acpi_numa_node_for_phys(phys);
            return phys;
        }
    }
    u64 phys = pmm_alloc_page();
    if (phys && out_node) *out_node = acpi_numa_node_for_phys(phys);
    return phys;
}

int pmm_numa_selftest(u64 *out_pages, u64 *out_ok) {
    const acpi_info_t *ai = acpi_get();
    u32 nodes = (ai && ai->numa_node_count) ? ai->numa_node_count : 1;
    if (nodes > 8) nodes = 8;
    u64 ok = 0, pages = 0;
    for (u32 n = 0; n < nodes; n++) {
        u64 got_node = 0xFFFFFFFFu;
        u64 phys = pmm_alloc_page_numa(n, &got_node);
        if (!phys) continue;
        pages++;
        if (got_node == n) ok++;
        pmm_free_page(phys);
    }
    if (out_pages) *out_pages = pages;
    if (out_ok) *out_ok = ok;
    return (pages == nodes && ok >= 1) ? 0 : -1;
}

u64 pmm_alloc_order(u8 order, mem_zone_type_t preferred_zone, bool zone_strict) {
    if (order > BUDDY_MAX_ORDER) return 0;

    if (zone_strict) {
        u64 phys = pmm_alloc_order_from_zone(preferred_zone, order);
        if (phys) {
            check_pressure(preferred_zone);
            return phys;
        }
        /* Try clean page-cache reclaim once if non-DMA and no higher-ranked lock held */
        if (preferred_zone != ZONE_DMA && g_reclaim_cb &&
            (!percpu_is_ready() || this_cpu()->lock_depth == 0)) {
            if (g_reclaim_cb(64) > 0) {
                phys = pmm_alloc_order_from_zone(preferred_zone, order);
                if (phys) return phys;
            }
        }
    }

    /* Non-strict fallback order: preferred -> NORMAL -> DMA32 -> DMA */
    static const mem_zone_type_t fallback[ZONE_COUNT] = {
        ZONE_NORMAL, ZONE_DMA32, ZONE_DMA
    };

    if (preferred_zone < ZONE_COUNT && zones[preferred_zone].total_pages > 0) {
        u64 phys = pmm_alloc_order_from_zone(preferred_zone, order);
        if (phys) {
            check_pressure(preferred_zone);
            return phys;
        }
    }

    for (int i = 0; i < ZONE_COUNT; i++) {
        mem_zone_type_t z = fallback[i];
        if (z == preferred_zone || zones[z].total_pages == 0) continue;
        u64 phys = pmm_alloc_order_from_zone(z, order);
        if (phys) {
            check_pressure(z);
            return phys;
        }
    }

    /* Out of buddy pages: invoke clean page-cache reclaim when safe for lockdep and retry once */
    if (g_reclaim_cb && (!percpu_is_ready() || this_cpu()->lock_depth == 0) &&
        g_reclaim_cb(128) > 0) {
        for (int i = 0; i < ZONE_COUNT; i++) {
            mem_zone_type_t z = fallback[i];
            if (zones[z].total_pages == 0) continue;
            u64 phys = pmm_alloc_order_from_zone(z, order);
            if (phys) return phys;
        }
    }

    kprintf_color(0xFFFF3333, "[PMM] ALLOC FAILED: no buddy block for order=%u (%lu pages)\n",
                  (unsigned)order, 1UL << order);
    return 0;
}

static u8 pages_to_order(u64 count) {
    u8 order = 0;
    u64 cap = 1;
    while (cap < count && order < 31) {
        cap <<= 1;
        order++;
    }
    return order;
}

u64 pmm_alloc_page(void) {
    mem_zone_type_t pref = (zones[ZONE_NORMAL].total_pages > 0) ? ZONE_NORMAL : ZONE_DMA32;
    return pmm_alloc_order(0, pref, false);
}

u64 pmm_alloc_pages(u64 count) {
    if (count == 0) return 0;
    u8 order = pages_to_order(count);
    mem_zone_type_t pref = (zones[ZONE_NORMAL].total_pages > 0) ? ZONE_NORMAL : ZONE_DMA32;
    return pmm_alloc_order(order, pref, false);
}

u64 pmm_alloc_page_zone(mem_zone_type_t zone) {
    return pmm_alloc_order(0, zone, true);
}

u64 pmm_alloc_pages_zone(u64 count, mem_zone_type_t zone) {
    if (count == 0) return 0;
    u8 order = pages_to_order(count);
    return pmm_alloc_order(order, zone, true);
}

void pmm_free_order(u64 phys_addr, u8 order) {
    if (!phys_addr && !pmm_pfn_valid(0)) return;
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg || (pg->flags & (PAGE_FLAG_RESERVED | PAGE_FLAG_HWPOISON))) return;

    for (;;) {
        u32 rc = __atomic_load_n(&pg->refcount, __ATOMIC_ACQUIRE);
        if (rc <= 1) {
            if (rc == 1 &&
                !__atomic_compare_exchange_n(&pg->refcount, &rc, 0, false,
                                             __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                continue;
            }
            break;
        }
        if (__atomic_compare_exchange_n(&pg->refcount, &rc, rc - 1, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return;
        }
    }

    mem_zone_type_t z = (mem_zone_type_t)pg->zone;
    if (z >= ZONE_COUNT) z = phys_to_zone(phys_addr);

    if (order == 0 && (z == ZONE_DMA32 || z == ZONE_NORMAL)) {
        u64 irq = irq_save_disable();
        u32 cpu = pmm_cpu_id();
        pcp_bucket_t *b = &g_pcp[cpu].o0[z];
        pg->flags = 0;
        pg->order = 0;
        pg->owner = 0;
        pg->mapping = NULL;
        pg->index = 0;
        pg->mapcount = 0;
        pg->lru_state = PAGE_LRU_PCP;
        pg->lru_next = b->head;
        pg->lru_prev = NULL;
        b->head = pg;
        b->count++;
        g_pcp[cpu].fast_frees++;
        bool need_drain = (b->count >= PCP_O0_HIGH);
        irq_restore(irq);
        if (need_drain) {
            irq = irq_save_disable();
            pcp_drain_o0(pmm_cpu_id(), z, PCP_O0_BATCH);
            irq_restore(irq);
        }
        return;
    }

    if (order == 2 && (z == ZONE_DMA32 || z == ZONE_NORMAL)) {
        u64 irq = irq_save_disable();
        u32 cpu = pmm_cpu_id();
        pcp_bucket_t *b = &g_pcp[cpu].o2[z];
        pg->flags = 0;
        pg->order = 2;
        pg->owner = 0;
        pg->mapping = NULL;
        pg->index = 0;
        pg->mapcount = 0;
        pg->lru_state = PAGE_LRU_PCP;
        pg->lru_next = b->head;
        pg->lru_prev = NULL;
        b->head = pg;
        b->count++;
        g_pcp[cpu].fast_frees++;
        bool need_drain = (b->count >= PCP_O2_HIGH);
        irq_restore(irq);
        if (need_drain) {
            irq = irq_save_disable();
            pcp_drain_o2(pmm_cpu_id(), z, PCP_O2_BATCH);
            irq_restore(irq);
        }
        return;
    }

    u64 f = spin_lock_irqsave(&zone_locks[z]);
    buddy_free_locked(z, pg, order);
    spin_unlock_irqrestore(&zone_locks[z], f);
}

void pmm_free_page(u64 phys_addr) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg) return;
    pmm_free_order(phys_addr, pg->order);
}

void pmm_free_pages(u64 phys_addr, u64 count) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg) return;
    u8 order = pg->order;
    if (order == 0 && count > 1) {
        order = pages_to_order(count);
    }
    pmm_free_order(phys_addr, order);
}

/* ---- Page descriptor access ---- */

page_t *pmm_get_page(u64 phys_addr) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (!pmm_pfn_valid(pfn)) return NULL;
    return pfn_to_page(pfn);
}

void pmm_page_ref(u64 phys_addr) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg || (pg->flags & PAGE_FLAG_RESERVED)) return;
    __atomic_add_fetch(&pg->refcount, 1, __ATOMIC_ACQ_REL);
}

bool pmm_page_unref(u64 phys_addr) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg || (pg->flags & PAGE_FLAG_RESERVED)) return false;
    u32 cur = __atomic_load_n(&pg->refcount, __ATOMIC_ACQUIRE);
    if (cur == 0) return false;
    u32 old = __atomic_sub_fetch(&pg->refcount, 1, __ATOMIC_ACQ_REL);
    if (old == 0) {
        pmm_free_order(phys_addr, pg->order);
        return true;
    }
    return false;
}

u32 pmm_page_refcount(u64 phys_addr) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg) return 0;
    return __atomic_load_n(&pg->refcount, __ATOMIC_ACQUIRE);
}

/* ---- Page flags ---- */

void pmm_page_set_flags(u64 phys_addr, u32 flags) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg) return;
    __atomic_or_fetch(&pg->flags, flags, __ATOMIC_ACQ_REL);
}

void pmm_page_clear_flags(u64 phys_addr, u32 flags) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg) return;
    __atomic_and_fetch(&pg->flags, ~flags, __ATOMIC_ACQ_REL);
}

bool pmm_page_has_flag(u64 phys_addr, u32 flag) {
    page_t *pg = pmm_get_page(phys_addr);
    if (!pg) return false;
    return (__atomic_load_n(&pg->flags, __ATOMIC_ACQUIRE) & flag) != 0;
}

/* ---- Memory pressure & reclaim registration ---- */

void pmm_register_pressure_cb(mem_pressure_cb_t cb) {
    if (pressure_cb_count < MAX_PRESSURE_CBS) {
        pressure_cbs[pressure_cb_count++] = cb;
    }
}

void pmm_register_reclaim_cb(pmm_reclaim_cb_t cb) {
    g_reclaim_cb = cb;
}

bool pmm_is_low_memory(void) {
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zones[z].total_pages > 0 &&
            zone_total_free_pages((mem_zone_type_t)z) <= zones[z].watermark.low) {
            return true;
        }
    }
    return false;
}

bool pmm_is_oom(void) {
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zones[z].total_pages > 0 &&
            zone_total_free_pages((mem_zone_type_t)z) > zones[z].watermark.min) {
            return false;
        }
    }
    return true;
}

/* ---- Ownership & Statistics ---- */

void pmm_set_owner(u64 phys_addr, yam_node_id_t owner) {
    page_t *pg = pmm_get_page(phys_addr);
    if (pg) pg->owner = owner;
}

u64 pmm_total_memory(void) { return total_mem; }

u64 pmm_free_memory(void) {
    u64 pages = 0;
    for (int z = 0; z < ZONE_COUNT; z++) {
        pages += zone_total_free_pages((mem_zone_type_t)z);
    }
    return pages << PAGE_SHIFT;
}

const mem_zone_t *pmm_get_zone(mem_zone_type_t zone) {
    if (zone >= ZONE_COUNT) return NULL;
    zones[zone].free_pages = zone_total_free_pages(zone);
    return &zones[zone];
}

u64 pmm_vmemmap_mapped_bytes(void) {
    return (vmemmap_mapped_2m_count * HUGE_PAGE_SIZE) +
           (vmemmap_mapped_4k_count * PAGE_SIZE);
}

u64 pmm_max_pfn(void) {
    return max_pfn_seen;
}

void pmm_get_pcp_stats(u64 *fast_allocs, u64 *fast_frees, u64 *buddy_fallbacks) {
    u64 fa = 0, ff = 0, bf = 0;
    for (u32 c = 0; c < MAX_PMM_CPUS; c++) {
        fa += __atomic_load_n(&g_pcp[c].fast_allocs, __ATOMIC_RELAXED);
        ff += __atomic_load_n(&g_pcp[c].fast_frees, __ATOMIC_RELAXED);
        bf += __atomic_load_n(&g_pcp[c].buddy_fallbacks, __ATOMIC_RELAXED);
    }
    if (fast_allocs) *fast_allocs = fa;
    if (fast_frees) *fast_frees = ff;
    if (buddy_fallbacks) *buddy_fallbacks = bf;
}

void pmm_print_stats(void) {
    u64 free_b = pmm_free_memory();
    kprintf_color(0xFF00DDFF, "\n[PMM] === Memory Statistics (vmemmap + Buddy + PCP) ===\n");
    kprintf("  Total: %lu MB | Free: %lu MB (%lu%%) | vmemmap: %lu KB\n",
            total_mem / (1024 * 1024), free_b / (1024 * 1024),
            total_mem > 0 ? (free_b * 100) / total_mem : 0,
            pmm_vmemmap_mapped_bytes() / 1024);
    const char *zn[] = { "DMA", "DMA32", "Normal" };
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zones[z].total_pages == 0) continue;
        u64 fp = zone_total_free_pages((mem_zone_type_t)z);
        kprintf("  [%s] %lu/%lu pages free (buddy=%lu pcp=%lu allocs=%lu) | %s\n",
                zn[z], fp, zones[z].total_pages,
                zones[z].buddy_free_pages, zone_pcp_free_pages((mem_zone_type_t)z),
                zones[z].alloc_count,
                fp <= zones[z].watermark.min ? "OOM" :
                fp <= zones[z].watermark.low ? "LOW" : "OK");
    }
}

/* ---- Sparse 4 TiB High-PFN Runtime Verification Helper ---- */

static u64 g_test_sparse_2m_phys = 0;

bool pmm_sparse_register_test_region(u64 phys_base, u64 size, bool usable) {
    (void)usable;
    if (size == 0 || phys_base >= VMEMMAP_MAX_PHYS) return false;
    u64 sec = (phys_base >> PAGE_SHIFT) >> VMEMMAP_SECTION_SHIFT;
    if (sec >= VMEMMAP_MAX_SECTIONS) return false;
    if (vmemmap_bitmap[sec >> 6] & (1ULL << (sec & 63u))) return true;

    u64 p2m = pmm_alloc_pages(512); /* order 9 = 2 MiB aligned */
    if (!p2m) return false;
    g_test_sparse_2m_phys = p2m;

    u64 va = VMEMMAP_BASE + (sec << HUGE_PAGE_SHIFT);
    u64 *kpml4 = vmm_get_kernel_pml4();
    if (!vmm_map_huge_page(kpml4, va, p2m,
                           VMM_FLAG_PRESENT | VMM_FLAG_WRITE | VMM_FLAG_GLOBAL | VMM_FLAG_NX)) {
        pmm_free_pages(p2m, 512);
        g_test_sparse_2m_phys = 0;
        return false;
    }

    __atomic_fetch_add(&vmemmap_mapped_2m_count, 1, __ATOMIC_RELAXED);
    vmemmap_init_section_descriptors(sec);
    return true;
}

void pmm_sparse_unregister_test_region(u64 phys_base, u64 size) {
    (void)size;
    u64 sec = (phys_base >> PAGE_SHIFT) >> VMEMMAP_SECTION_SHIFT;
    if (sec >= VMEMMAP_MAX_SECTIONS) return;
    if (!(vmemmap_bitmap[sec >> 6] & (1ULL << (sec & 63u)))) return;

    vmemmap_mark_section(sec, false);
    u64 va = VMEMMAP_BASE + (sec << HUGE_PAGE_SHIFT);
    u64 *kpml4 = vmm_get_kernel_pml4();
    u64 pml4_i = (va >> 39) & 0x1FFu;
    u64 pdpt_i = (va >> 30) & 0x1FFu;
    u64 pd_i   = (va >> 21) & 0x1FFu;
    if (kpml4[pml4_i] & VMM_FLAG_PRESENT) {
        u64 *pdpt = (u64 *)vmm_phys_to_virt(kpml4[pml4_i] & 0x000FFFFFFFFFF000ULL);
        if (pdpt[pdpt_i] & VMM_FLAG_PRESENT) {
            u64 pd_phys = pdpt[pdpt_i] & 0x000FFFFFFFFFF000ULL;
            u64 *pd = (u64 *)vmm_phys_to_virt(pd_phys);
            if ((pd[pd_i] & VMM_FLAG_PRESENT) && (pd[pd_i] & VMM_FLAG_HUGE)) {
                pd[pd_i] = 0;
                vmm_shootdown_mm_range(NULL, va, va + HUGE_PAGE_SIZE, false);
                bool pd_empty = true;
                for (u32 k = 0; k < 512; k++) {
                    if (pd[k] != 0) { pd_empty = false; break; }
                }
                if (pd_empty) {
                    pdpt[pdpt_i] = 0;
                    vmm_flush_tlb_all();
                    pmm_free_page(pd_phys);
                }
            }
        }
    }
    if (g_test_sparse_2m_phys) {
        pmm_free_pages(g_test_sparse_2m_phys, 512);
        g_test_sparse_2m_phys = 0;
        __atomic_fetch_sub(&vmemmap_mapped_2m_count, 1, __ATOMIC_RELAXED);
    }
}

/* ---- Zone & Buddy Audit Invariant ---- */

bool pmm_audit_zones(void) {
    bool ok = true;
    for (int z = 0; z < ZONE_COUNT; z++) {
        u64 f = spin_lock_irqsave(&zone_locks[z]);
        u64 counted_buddy = 0;
        for (u8 order = 0; order <= BUDDY_MAX_ORDER; order++) {
            u64 cnt = 0;
            page_t *prev = NULL;
            for (page_t *pg = free_areas[z][order].head; pg; pg = pg->lru_next) {
                u64 pfn = page_to_pfn(pg);
                if (!pmm_pfn_valid(pfn) ||
                    pg->lru_state != PAGE_LRU_BUDDY ||
                    pg->order != order ||
                    pg->zone != (u16)z ||
                    pg->lru_prev != prev ||
                    pg->refcount != 0 ||
                    (pfn & ((1ULL << order) - 1)) != 0) {
                    ok = false;
                    break;
                }
                counted_buddy += (1ULL << order);
                cnt++;
                prev = pg;
            }
            if (cnt != free_areas[z][order].nr_free) {
                ok = false;
            }
        }
        u64 rep_buddy = zones[z].buddy_free_pages;
        spin_unlock_irqrestore(&zone_locks[z], f);

        if (counted_buddy != rep_buddy) {
            kprintf_color(0xFFFF3333,
                          "[PMM] [ FAIL ] audit zone %d: counted_buddy=%lu rep_buddy=%lu\n",
                          z, counted_buddy, rep_buddy);
            ok = false;
        }
    }
    return ok;
}

/* ---- Self-Test ---- */

static volatile u64 g_poisoned_pages = 0;

u64 pmm_poisoned_page_count(void) {
    return __atomic_load_n(&g_poisoned_pages, __ATOMIC_RELAXED);
}

/* Remove a single 4 KiB page from allocator circulation permanently.
 * If the page is currently sitting on a buddy free list (possibly inside a
 * larger order block), split down to order 0 and isolate the target page. */
int pmm_offline_page(u64 phys_addr, bool hard) {
    u64 pfn = phys_addr >> PAGE_SHIFT;
    if (!pmm_pfn_valid(pfn)) return -1;
    page_t *pg = pfn_to_page(pfn);
    if (pg->flags & PAGE_FLAG_HWPOISON) return 0;

    /* Flush PCP caches so a free copy isn't lingering in another bucket */
    pmm_drain_all_pcp();

    mem_zone_type_t z = (mem_zone_type_t)(pg->zone < ZONE_COUNT ? pg->zone : ZONE_DMA32);
    u64 f = spin_lock_irqsave(&zone_locks[z]);
    if (pg->flags & PAGE_FLAG_HWPOISON) {
        spin_unlock_irqrestore(&zone_locks[z], f);
        return 0;
    }

    /* Check if target page lies inside a free buddy block of any order */
    for (u8 ord = 0; ord <= BUDDY_MAX_ORDER; ord++) {
        u64 head_pfn = pfn & ~((1ULL << ord) - 1ULL);
        page_t *head = pfn_to_page(head_pfn);
        if (head->lru_state == PAGE_LRU_BUDDY && head->order == ord) {
            buddy_list_remove(z, ord, head);
            u64 cur_pfn = head_pfn;
            u8 cur_ord = ord;
            while (cur_ord > 0) {
                cur_ord--;
                u64 half = 1ULL << cur_ord;
                if (pfn < cur_pfn + half) {
                    page_t *right = pfn_to_page(cur_pfn + half);
                    right->flags = 0;
                    right->refcount = 0;
                    right->zone = (u16)z;
                    buddy_list_push(z, cur_ord, right);
                } else {
                    page_t *left = pfn_to_page(cur_pfn);
                    left->flags = 0;
                    left->refcount = 0;
                    left->zone = (u16)z;
                    buddy_list_push(z, cur_ord, left);
                    cur_pfn += half;
                }
            }
            if (zones[z].buddy_free_pages > 0) zones[z].buddy_free_pages--;
            if (zones[z].free_pages > 0) zones[z].free_pages--;
            head = pfn_to_page(pfn);
            head->lru_state = PAGE_LRU_NONE;
            head->lru_next = NULL;
            head->lru_prev = NULL;
            break;
        }
    }

    pg->flags |= PAGE_FLAG_HWPOISON | PAGE_FLAG_RESERVED;
    __atomic_fetch_add(&g_poisoned_pages, 1ULL, __ATOMIC_RELAXED);
    spin_unlock_irqrestore(&zone_locks[z], f);
    kprintf("[RAS-PMM] offlined %s bad page phys=0x%lx pfn=%lu total_poisoned=%lu\n",
            hard ? "hard(UE)" : "soft(CE)",
            (unsigned long)(pfn << PAGE_SHIFT), (unsigned long)pfn,
            (unsigned long)pmm_poisoned_page_count());
    return 0;
}

void pmm_self_test(void) {
    kprintf_color(0xFFFFDD00, "\n[PMM] === Sparse vmemmap + Buddy + PCP Self-Test ===\n");

    pmm_drain_all_pcp();
    bool init_audit = pmm_audit_zones();
    kprintf("[PMM] Test 0 - Initial zone audit: %s\n", init_audit ? "PASS" : "[ FAIL ]");

    u64 free_before = pmm_free_memory();
    u64 zone_free_before[ZONE_COUNT];
    for (int z = 0; z < ZONE_COUNT; z++) {
        zone_free_before[z] = zone_total_free_pages((mem_zone_type_t)z);
    }

    /* Test 1 & 2: Basic allocation */
    u64 p1 = pmm_alloc_page();
    u64 p2 = pmm_alloc_page();
    kprintf("[PMM] Test 1/2 - Alloc pages: p1=0x%lx p2=0x%lx %s\n",
            p1, p2, (p1 && p2 && p1 != p2) ? "PASS" : "FAIL");

    /* Test 3/4/5: Refcount check */
    u32 rc = pmm_page_refcount(p1);
    pmm_page_ref(p1);
    u32 rc2 = pmm_page_refcount(p1);
    pmm_page_unref(p1);
    u32 rc3 = pmm_page_refcount(p1);
    kprintf("[PMM] Test 3-5 - Refcount (%u -> %u -> %u): %s\n",
            rc, rc2, rc3, (rc == 1 && rc2 == 2 && rc3 == 1) ? "PASS" : "FAIL");

    pmm_free_page(p1);
    pmm_free_page(p2);

    /* Test 7: Zone allocation */
    u64 dma_page = pmm_alloc_page_zone(ZONE_DMA);
    kprintf("[PMM] Test 7 - DMA alloc: 0x%lx %s\n", dma_page,
            (dma_page && dma_page < ZONE_DMA_LIMIT) ? "PASS" : "SKIP(no DMA)");
    if (dma_page) pmm_free_page(dma_page);

    /* Test 8: Page flags */
    u64 p3 = pmm_alloc_page();
    pmm_page_set_flags(p3, PAGE_FLAG_DIRTY | PAGE_FLAG_LRU);
    bool has_dirty = pmm_page_has_flag(p3, PAGE_FLAG_DIRTY);
    bool has_lru = pmm_page_has_flag(p3, PAGE_FLAG_LRU);
    pmm_page_clear_flags(p3, PAGE_FLAG_DIRTY);
    bool clr_ok = !pmm_page_has_flag(p3, PAGE_FLAG_DIRTY);
    kprintf("[PMM] Test 8 - Flags: %s\n", (has_dirty && has_lru && clr_ok) ? "PASS" : "FAIL");
    pmm_free_page(p3);

    /* Test 9: Sparse 4 TiB high-PFN vmemmap verification */
    const u64 four_tib = 0x40000000000ULL; /* 4 TiB */
    const u64 two_tib  = 0x20000000000ULL; /* 2 TiB unpopulated hole */
    u64 vm_before = pmm_vmemmap_mapped_bytes();
    bool sparse_ok = pmm_sparse_register_test_region(four_tib, VMEMMAP_SECTION_BYTES, false);
    u64 vm_after = pmm_vmemmap_mapped_bytes();
    page_t *p_4t = pmm_get_page(four_tib);
    page_t *p_2t = pmm_get_page(two_tib);
    bool arith_ok = (p_4t == pfn_to_page(four_tib >> PAGE_SHIFT)) &&
                    (page_to_phys(p_4t) == four_tib) &&
                    (p_2t == NULL) &&
                    ((vm_after - vm_before) == HUGE_PAGE_SIZE);
    if (p_4t) {
        p_4t->owner = 0x42424242ULL;
        if (p_4t->owner != 0x42424242ULL) arith_ok = false;
    }
    pmm_sparse_unregister_test_region(four_tib, VMEMMAP_SECTION_BYTES);
    bool unreg_ok = (pmm_get_page(four_tib) == NULL) && (pmm_vmemmap_mapped_bytes() == vm_before);
    kprintf_color((sparse_ok && arith_ok && unreg_ok) ? 0xFF00FF88 : 0xFFFF3333,
                  "[PMM] Sparse 4 TiB vmemmap (O(1) pfn_to_page + 2 MiB delta): %s\n",
                  (sparse_ok && arith_ok && unreg_ok) ? "PASS" : "[ FAIL ]");

    /* Test 10: 1,000 random buddy/PCP alloc/free cycles across ZONE_DMA and ZONE_DMA32 */
    u64 slots[64];
    u64 slot_pages[64];
    memset(slots, 0, sizeof(slots));
    memset(slot_pages, 0, sizeof(slot_pages));
    u32 rng = 0x9E3779B9u;
    bool stress_ok = init_audit && sparse_ok && arith_ok && unreg_ok;
    static const u64 page_choices[3] = { 1, 4, 16 };

    for (u32 cycle = 0; cycle < 1000 && stress_ok; cycle++) {
        rng = rng * 1664525u + 1013904223u;
        u32 idx = (rng >> 16) & 63u;
        if (slots[idx] != 0) {
            pmm_free_pages(slots[idx], slot_pages[idx]);
            slots[idx] = 0;
            slot_pages[idx] = 0;
        } else {
            mem_zone_type_t z = ((rng >> 8) & 1u) ? ZONE_DMA : ZONE_DMA32;
            u64 npages = page_choices[(rng >> 4) % 3u];
            u64 addr = pmm_alloc_pages_zone(npages, z);
            if (addr != 0) {
                slots[idx] = addr;
                slot_pages[idx] = npages;
            }
        }
        if (((cycle + 1) % 100u) == 0u) {
            if (!pmm_audit_zones()) stress_ok = false;
        }
    }
    for (u32 i = 0; i < 64; i++) {
        if (slots[i] != 0) {
            pmm_free_pages(slots[i], slot_pages[i]);
            slots[i] = 0;
        }
    }
    pmm_drain_all_pcp();
    if (!pmm_audit_zones()) stress_ok = false;

    u64 free_after = pmm_free_memory();
    bool zero_drift = (free_after == free_before);
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zone_total_free_pages((mem_zone_type_t)z) != zone_free_before[z]) zero_drift = false;
    }
    if (!zero_drift) {
        kprintf("[PMM] Drift detail: free_before=%lu free_after=%lu (delta=%ld B)\n",
                free_before, free_after, (long)(free_after - free_before));
    }
    kprintf_color((stress_ok && zero_drift) ? 0xFF00FF88 : 0xFFFF3333,
                  "[PMM] Zone audit 1000-cycle stress: %s\n",
                  (stress_ok && zero_drift) ? "PASS" : "[ FAIL ]");

    kprintf("[PMM] Test 9 - Free mem restored: %s\n", zero_drift ? "PASS" : "[ FAIL ]");
    kprintf("[PMM] Test 10 - Low memory: %s | OOM: %s\n",
            pmm_is_low_memory() ? "YES" : "NO",
            pmm_is_oom() ? "YES" : "NO");

    pmm_print_stats();
    kprintf_color((stress_ok && zero_drift) ? 0xFF00FF88 : 0xFFFF3333,
                  "[PMM] Sparse vmemmap + Buddy + PCP self-test: %s\n\n",
                  (stress_ok && zero_drift) ? "PASS" : "[ FAIL ]");
}
