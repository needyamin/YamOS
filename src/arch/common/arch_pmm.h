/* ============================================================================
 * YamOS Multi-Arch Physical Memory Manager (4 KiB Bitmap + 2 MiB Huge Pages
 * + CoW Page Refcounts) shared by AArch64 and RISC-V 64 kernels.
 * ============================================================================ */
#ifndef YAM_ARCH_COMMON_ARCH_PMM_H
#define YAM_ARCH_COMMON_ARCH_PMM_H

#include "mini_arch.h"

#define APMM_PAGE_SIZE      4096ULL
#define APMM_HUGE_SIZE      (2ULL * 1024 * 1024)
#define APMM_MAX_PAGES      (262144u) /* up to 1 GiB tracked per arena */
#define APMM_BITMAP_WORDS   (APMM_MAX_PAGES / 64u)

typedef struct {
    u64 base;
    u64 total_pages;
    u64 free_pages;
    u64 alloc_count;
    u64 free_count;
    volatile u32 lock;
    u64 bitmap[APMM_BITMAP_WORDS];
    u16 refcnt[APMM_MAX_PAGES];
} arch_pmm_t;

static arch_pmm_t g_apmm;

static inline void apmm_lock(void) {
    while (__atomic_test_and_set(&g_apmm.lock, __ATOMIC_ACQUIRE)) { }
}
static inline void apmm_unlock(void) {
    __atomic_clear(&g_apmm.lock, __ATOMIC_RELEASE);
}

static inline void apmm_init(u64 mem_base, u64 mem_size, u64 reserve_end) {
    mini_memset(&g_apmm, 0, sizeof(g_apmm));
    u64 start = (reserve_end + APMM_PAGE_SIZE - 1ULL) & ~(APMM_PAGE_SIZE - 1ULL);
    if (start < mem_base) start = mem_base;
    u64 end = mem_base + mem_size;
    if (end <= start) return;
    u64 npages = (end - start) / APMM_PAGE_SIZE;
    if (npages > APMM_MAX_PAGES) npages = APMM_MAX_PAGES;
    g_apmm.base = start;
    g_apmm.total_pages = npages;
    g_apmm.free_pages = npages;
}

static inline bool apmm_contains(u64 phys) {
    if (phys < g_apmm.base) return false;
    u64 idx = (phys - g_apmm.base) / APMM_PAGE_SIZE;
    return idx < g_apmm.total_pages;
}

static inline u64 apmm_alloc_page(void) {
    apmm_lock();
    for (u64 i = 0; i < g_apmm.total_pages; i++) {
        u64 w = i >> 6;
        u64 bit = 1ULL << (i & 63u);
        if ((g_apmm.bitmap[w] & bit) == 0) {
            g_apmm.bitmap[w] |= bit;
            g_apmm.refcnt[i] = 1;
            g_apmm.free_pages--;
            g_apmm.alloc_count++;
            apmm_unlock();
            u64 pa = g_apmm.base + i * APMM_PAGE_SIZE;
            mini_memset((void *)(uintptr_t)pa, 0, APMM_PAGE_SIZE);
            return pa;
        }
    }
    apmm_unlock();
    return 0;
}

static inline u64 apmm_alloc_pages(u64 count, u64 align_bytes) {
    if (count == 0) return 0;
    if (count == 1 && align_bytes <= APMM_PAGE_SIZE) return apmm_alloc_page();
    u64 align_pages = (align_bytes > APMM_PAGE_SIZE) ? (align_bytes / APMM_PAGE_SIZE) : 1u;
    apmm_lock();
    u64 start_idx = 0;
    u64 base_mod = (g_apmm.base / APMM_PAGE_SIZE) % align_pages;
    if (base_mod) start_idx = align_pages - base_mod;
    for (u64 i = start_idx; i + count <= g_apmm.total_pages; i += align_pages) {
        bool ok = true;
        for (u64 j = 0; j < count; j++) {
            u64 idx = i + j;
            if (g_apmm.bitmap[idx >> 6] & (1ULL << (idx & 63u))) { ok = false; break; }
        }
        if (ok) {
            for (u64 j = 0; j < count; j++) {
                u64 idx = i + j;
                g_apmm.bitmap[idx >> 6] |= (1ULL << (idx & 63u));
                g_apmm.refcnt[idx] = 1;
            }
            g_apmm.free_pages -= count;
            g_apmm.alloc_count += count;
            apmm_unlock();
            u64 pa = g_apmm.base + i * APMM_PAGE_SIZE;
            mini_memset((void *)(uintptr_t)pa, 0, (usize)(count * APMM_PAGE_SIZE));
            return pa;
        }
    }
    apmm_unlock();
    return 0;
}

static inline u64 apmm_alloc_huge_2m(void) {
    return apmm_alloc_pages(APMM_HUGE_SIZE / APMM_PAGE_SIZE, APMM_HUGE_SIZE);
}

static inline void apmm_page_ref(u64 phys) {
    if (!apmm_contains(phys)) return;
    u64 idx = (phys - g_apmm.base) / APMM_PAGE_SIZE;
    apmm_lock();
    if (g_apmm.refcnt[idx] < 65535u) g_apmm.refcnt[idx]++;
    apmm_unlock();
}

static inline u16 apmm_page_refcount(u64 phys) {
    if (!apmm_contains(phys)) return 0;
    u64 idx = (phys - g_apmm.base) / APMM_PAGE_SIZE;
    return g_apmm.refcnt[idx];
}

static inline void apmm_free_page(u64 phys) {
    if (!apmm_contains(phys)) return;
    u64 idx = (phys - g_apmm.base) / APMM_PAGE_SIZE;
    apmm_lock();
    u64 w = idx >> 6;
    u64 bit = 1ULL << (idx & 63u);
    if (g_apmm.bitmap[w] & bit) {
        if (g_apmm.refcnt[idx] > 1) {
            g_apmm.refcnt[idx]--;
        } else {
            g_apmm.refcnt[idx] = 0;
            g_apmm.bitmap[w] &= ~bit;
            g_apmm.free_pages++;
            g_apmm.free_count++;
        }
    }
    apmm_unlock();
}

#endif /* YAM_ARCH_COMMON_ARCH_PMM_H */
