/* ============================================================================
 * YamKernel — Physical Memory Manager (Sparse 2 MiB vmemmap + Buddy + PCP)
 * Phase 4: Up to 64 TiB physical RAM (4-level vmemmap), order-0..11 binary
 *          buddy allocator, lockless per-CPU page-frame caches (PCP).
 * ============================================================================ */

#ifndef _MEM_PMM_H
#define _MEM_PMM_H

#include <nexus/types.h>

/* Page size = 4KB */
#define PAGE_SIZE  4096ULL
#define PAGE_SHIFT 12

/* Sparse vmemmap virtual aperture (1 TiB covers 64 TiB physical RAM at 64B/page) */
#define VMEMMAP_BASE           0xFFFFD00000000000ULL
#define VMEMMAP_MAX_PHYS       (1ULL << 46)                      /* 64 TiB */
#define VMEMMAP_MAX_PFN        (VMEMMAP_MAX_PHYS >> PAGE_SHIFT) /* 2^34 PFNs */
#define VMEMMAP_SECTION_SHIFT  15                               /* 32768 PFNs = 128 MiB PA = 2 MiB vmemmap */
#define VMEMMAP_SECTION_PAGES  (1ULL << VMEMMAP_SECTION_SHIFT)
#define VMEMMAP_SECTION_BYTES  (VMEMMAP_SECTION_PAGES << PAGE_SHIFT) /* 128 MiB */
#define VMEMMAP_MAX_SECTIONS   (VMEMMAP_MAX_PFN >> VMEMMAP_SECTION_SHIFT) /* 524,288 */

/* Binary buddy allocator orders: 0 (4 KiB) .. 11 (8 MiB), order 9 = 2 MiB */
#define BUDDY_MAX_ORDER 11
#define BUDDY_HUGE_ORDER 9

/* ---- Memory Zones (Linux-inspired) ---- */
typedef enum {
    ZONE_DMA     = 0,   /* 0 – 16 MB:  ISA DMA-capable memory */
    ZONE_DMA32   = 1,   /* 0 – 4 GB:   32-bit DMA-capable memory */
    ZONE_NORMAL  = 2,   /* 4 GB+:      General-purpose memory */
    ZONE_COUNT   = 3
} mem_zone_type_t;

#define ZONE_DMA_LIMIT      0x1000000ULL     /* 16 MB */
#define ZONE_DMA32_LIMIT    0x100000000ULL   /* 4 GB */

/* Watermark levels for memory pressure */
typedef struct {
    u64 min;    /* Below this: OOM territory */
    u64 low;    /* Below this: start reclaiming */
    u64 high;   /* Above this: all clear */
} watermark_t;

typedef struct {
    mem_zone_type_t type;
    u64             start;          /* Zone physical start */
    u64             end;            /* Zone physical end */
    u64             total_pages;    /* Total usable pages in zone */
    u64             free_pages;     /* Total free pages (buddy + PCP) */
    u64             buddy_free_pages; /* Free pages currently in buddy lists */
    u64             alloc_count;    /* Total allocations from this zone */
    watermark_t     watermark;      /* Pressure thresholds (in pages) */
} mem_zone_t;

/* ---- Page Descriptor (64-byte cache-line aligned, mapped in vmemmap) ---- */
#define PAGE_FLAG_RESERVED   (1u << 0)  /* Firmware/MMIO/metadata — don't touch */
#define PAGE_FLAG_SLAB       (1u << 1)  /* Belongs to SLUB allocator */
#define PAGE_FLAG_COMPOUND   (1u << 2)  /* Head of a compound (multi-page/huge) block */
#define PAGE_FLAG_LRU        (1u << 3)  /* On page-cache LRU list */
#define PAGE_FLAG_DIRTY      (1u << 4)  /* Page has dirty file data */
#define PAGE_FLAG_LOCKED     (1u << 5)  /* Page is pinned (no reclaim) */
#define PAGE_FLAG_COW        (1u << 6)  /* Copy-on-Write shared page */
#define PAGE_FLAG_AI_PINNED  (1u << 7)  /* Pinned for DMA/off-heap use */
#define PAGE_FLAG_ACTIVE     (1u << 8)  /* Active LRU list */
#define PAGE_FLAG_REFERENCED (1u << 9)  /* Second-chance access bit */
#define PAGE_FLAG_WRITEBACK  (1u << 10) /* Dirty writeback in progress */
#define PAGE_FLAG_HWPOISON   (1u << 11) /* Hardware ECC/MCE poisoned page — never allocate */
/* Phase 8 t1: MGLRU generation (0 = youngest .. 3 = oldest) in flags bits 16-19 */
#define PAGE_GEN_SHIFT       16
#define PAGE_GEN_MASK        (0xFu << PAGE_GEN_SHIFT)
#define MGLRU_NR_GENS        4

typedef enum {
    PAGE_LRU_NONE     = 0,
    PAGE_LRU_INACTIVE = 1,
    PAGE_LRU_ACTIVE   = 2,
    PAGE_LRU_BUDDY    = 3,
    PAGE_LRU_PCP      = 4,
} page_lru_state_t;

struct address_space;
struct kmem_cache;

typedef struct page {
    volatile u32    refcount;       /* +0:  Reference count (atomic) */
    u32             flags;          /* +4:  PAGE_FLAG_* bitmask */
    u16             zone;           /* +8:  mem_zone_type_t */
    u8              order;          /* +10: Buddy order (0..11) */
    u8              lru_state;      /* +11: page_lru_state_t */
    u32             mapcount;       /* +12: Page-cache / PTE mapcount */
    yam_node_id_t   owner;          /* +16: Owning YamGraph node (0 = kernel) */
    struct page    *lru_next;       /* +24: Buddy / LRU / PCP / Slab list next */
    struct page    *lru_prev;       /* +32: Buddy / LRU / Slab list prev */
    union {
        struct address_space *mapping;    /* +40: File page cache owner */
        struct kmem_cache    *slab_cache; /* +40: Owning kmem_cache */
        u64                   private_data; /* +40 */
    };
    union {
        u64                   index;      /* +48: Page offset in address_space */
        void                 *slab_freelist; /* +48: SLUB per-page object freelist */
    };
    union {
        u64                   last_access; /* +56: LRU access timestamp */
        struct {
            u32               inuse;       /* +56: SLUB active object count */
            u32               objects;     /* +60: SLUB total object count */
        } slab;
    };
} __attribute__((aligned(64))) page_t;

_Static_assert(sizeof(page_t) == 64, "page_t must be exactly 64 bytes");

/* O(1) vmemmap PFN <-> page_t conversions */
static inline page_t *pfn_to_page(u64 pfn) {
    return ((page_t *)VMEMMAP_BASE) + pfn;
}

static inline u64 page_to_pfn(const page_t *pg) {
    return (u64)(pg - (const page_t *)VMEMMAP_BASE);
}

static inline u64 page_to_phys(const page_t *pg) {
    return page_to_pfn(pg) << PAGE_SHIFT;
}

/* ---- Memory pressure & reclaim callbacks ---- */
typedef void (*mem_pressure_cb_t)(mem_zone_type_t zone, u64 free_pages);
typedef u64  (*pmm_reclaim_cb_t)(u64 target_pages);
#define MAX_PRESSURE_CBS 8

/* ---- Public API ---- */

void pmm_init(void *memmap_response, u64 hhdm_offset);

bool pmm_pfn_valid(u64 pfn);
static inline page_t *phys_to_page(u64 phys) {
    u64 pfn = phys >> PAGE_SHIFT;
    return pmm_pfn_valid(pfn) ? pfn_to_page(pfn) : NULL;
}

/* Basic allocation */
u64  pmm_alloc_page(void);
u64  pmm_alloc_pages(u64 count);
void pmm_free_page(u64 phys_addr);
void pmm_free_pages(u64 phys_addr, u64 count);

/* Zone-aware and order-aware allocation */
u64  pmm_alloc_page_zone(mem_zone_type_t zone);
u64  pmm_alloc_pages_zone(u64 count, mem_zone_type_t zone);
/* Phase 9 t6: NUMA node-local allocation + self-test */
u64  pmm_alloc_page_numa(u32 node, u64 *out_node);
int  pmm_numa_selftest(u64 *out_pages, u64 *out_ok);
u64  pmm_alloc_order(u8 order, mem_zone_type_t zone, bool zone_strict);
void pmm_free_order(u64 phys_addr, u8 order);

/* Page descriptor access */
page_t *pmm_get_page(u64 phys_addr);
void    pmm_page_ref(u64 phys_addr);
bool    pmm_page_unref(u64 phys_addr);
u32     pmm_page_refcount(u64 phys_addr);

/* Page flags */
void    pmm_page_set_flags(u64 phys_addr, u32 flags);
void    pmm_page_clear_flags(u64 phys_addr, u32 flags);
bool    pmm_page_has_flag(u64 phys_addr, u32 flag);

/* Memory pressure & reclaim */
void    pmm_register_pressure_cb(mem_pressure_cb_t cb);
void    pmm_register_reclaim_cb(pmm_reclaim_cb_t cb);
bool    pmm_is_low_memory(void);
bool    pmm_is_oom(void);

/* Ownership */
void pmm_set_owner(u64 phys_addr, yam_node_id_t owner);

/* Statistics & sparse vmemmap introspection */
u64  pmm_total_memory(void);
u64  pmm_free_memory(void);
const mem_zone_t *pmm_get_zone(mem_zone_type_t zone);
void pmm_print_stats(void);
u64  pmm_vmemmap_mapped_bytes(void);
u64  pmm_max_pfn(void);
void pmm_get_pcp_stats(u64 *fast_allocs, u64 *fast_frees, u64 *buddy_fallbacks);
void pmm_drain_all_pcp(void);

/* Sparse high-PFN verification helpers */
bool pmm_sparse_register_test_region(u64 phys_base, u64 size, bool usable);
void pmm_sparse_unregister_test_region(u64 phys_base, u64 size);

/* Phase 1 RAS: bad-page offlining (hard = UE/HWPOISON, soft = CE threshold) */
int  pmm_offline_page(u64 phys_addr, bool hard);
u64  pmm_poisoned_page_count(void);

/* Self-test & audit */
bool pmm_audit_zones(void);
void pmm_self_test(void);

#endif /* _MEM_PMM_H */
