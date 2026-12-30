/* ============================================================================
 * YamKernel — Swap Core
 * ============================================================================
 * Swap entries live in non-present PTEs: bit 12 marks a swap entry, bit 1
 * selects the backend (0 = zram0, 1 = disk), and bits 13..51 carry the slot
 * index. Every slot has a u16 reference count so fork() can share a swapped
 * page between parent and child: whichever side faults first materialises a
 * private physical page from the compressed copy and drops its reference.
 */
#include <nexus/panic.h>
#include "swap.h"
#include "vmm.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../mem/heap.h"
#include "../mem/pmm.h"

static spinlock_t g_swap_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_RECLAIM, "swap");

static u8  *g_zram_bitmap = NULL;       /* 1 bit per slot: allocated */
static u16 *g_zram_ref = NULL;          /* reference count per slot */
static u8  *g_disk_bitmap = NULL;
static u16 *g_disk_ref = NULL;
static u32 g_zram_total = ZRAM_MAX_SLOTS;
static u32 g_zram_used = 0;

static block_device_t *g_disk_dev = NULL;
static u64 g_disk_start_lba = 0;
static u64 g_disk_sectors = 0;
static u32 g_disk_total = 0;
static u32 g_disk_used = 0;

static u64 g_stat_swap_out = 0;
static u64 g_stat_swap_in = 0;
static u64 g_stat_out_fail = 0;
static u64 g_stat_in_fail = 0;
static u64 g_stat_bytes_out = 0;
static u64 g_stat_bytes_in = 0;
static u64 g_stat_oom_avoided = 0;
static u64 g_stat_fork_shared = 0;

static inline bool bmp_test(const u8 *b, u32 i) { return (b[i >> 3] & (u8)(1u << (i & 7u))) != 0; }
static inline void bmp_set(u8 *b, u32 i) { b[i >> 3] |= (u8)(1u << (i & 7u)); }
static inline void bmp_clr(u8 *b, u32 i) { b[i >> 3] &= (u8)~(1u << (i & 7u)); }

static u32 swap_alloc_slot_locked(bool disk) {
    u32 total = disk ? g_disk_total : g_zram_total;
    u8 *bmp = disk ? g_disk_bitmap : g_zram_bitmap;
    if (!bmp || total == 0) return 0xFFFFFFFFu;
    u32 start = disk ? g_disk_used : g_zram_used;
    for (u32 pass = 0; pass < 2; pass++) {
        u32 lo = (pass == 0) ? start : 0;
        u32 hi = (pass == 0) ? total : start;
        for (u32 i = lo; i < hi; i++) {
            if (!bmp_test(bmp, i)) {
                bmp_set(bmp, i);
                if (disk) { g_disk_ref[i] = 1; g_disk_used++; }
                else      { g_zram_ref[i] = 1; g_zram_used++; }
                return i;
            }
        }
    }
    return 0xFFFFFFFFu;
}

static void swap_free_slot_locked(bool disk, u32 slot) {
    u32 total = disk ? g_disk_total : g_zram_total;
    u8 *bmp = disk ? g_disk_bitmap : g_zram_bitmap;
    u16 *ref = disk ? g_disk_ref : g_zram_ref;
    if (!bmp || slot >= total) return;
    if (ref[slot] > 1) {
        ref[slot]--;
        return;
    }
    ref[slot] = 0;
    bmp_clr(bmp, slot);
    if (disk) { if (g_disk_used > 0) g_disk_used--; }
    else      { if (g_zram_used > 0) g_zram_used--; }
}

void swap_init(void) {
    zram_init();
    if (!g_zram_bitmap) {
        g_zram_total = ZRAM_MAX_SLOTS;
        g_zram_bitmap = (u8 *)kmalloc((g_zram_total + 7u) / 8u);
        g_zram_ref = (u16 *)kmalloc(sizeof(u16) * g_zram_total);
        if (!g_zram_bitmap || !g_zram_ref) {
            kprintf_color(0xFFFF3333, "[SWAP] failed to allocate zram swap metadata\n");
            return;
        }
        memset(g_zram_bitmap, 0, (g_zram_total + 7u) / 8u);
        memset(g_zram_ref, 0, sizeof(u16) * g_zram_total);
    }
    kprintf_color(0xFF00FF88,
                  "[SWAP] initialized: zram0 slots=%u (%u MiB), disk_swap=%s\n",
                  g_zram_total, (g_zram_total * 4u) / 1024u,
                  g_disk_dev ? "on" : "off");
}

static int swap_store_disk(const void *page) {
    if (!g_disk_dev || !g_disk_dev->write) return -1;
    u32 slot = 0xFFFFFFFFu;
    u64 f = spin_lock_irqsave(&g_swap_lock);
    slot = swap_alloc_slot_locked(true);
    spin_unlock_irqrestore(&g_swap_lock, f);
    if (slot == 0xFFFFFFFFu) return -1;
    u64 lba = g_disk_start_lba + (u64)slot * 8ULL;
    if (g_disk_dev->write(g_disk_dev, lba, 8, page) != 0) {
        f = spin_lock_irqsave(&g_swap_lock);
        swap_free_slot_locked(true, slot);
        spin_unlock_irqrestore(&g_swap_lock, f);
        return -1;
    }
    return (int)slot;
}

u64 swap_store_page(const void *page) {
    if (!page) return 0;
    u64 f = spin_lock_irqsave(&g_swap_lock);
    u32 slot = swap_alloc_slot_locked(false);
    spin_unlock_irqrestore(&g_swap_lock, f);
    if (slot != 0xFFFFFFFFu) {
        if (zram_slot_write(slot, page) == 0) {
            g_stat_swap_out++;
            g_stat_bytes_out += ZRAM_PAGE_SIZE;
            return vmm_make_swap_pte((u64)slot, false);
        }
        f = spin_lock_irqsave(&g_swap_lock);
        swap_free_slot_locked(false, slot);
        spin_unlock_irqrestore(&g_swap_lock, f);
    }
    if (g_disk_dev) {
        int dslot = swap_store_disk(page);
        if (dslot >= 0) {
            g_stat_swap_out++;
            g_stat_bytes_out += ZRAM_PAGE_SIZE;
            return vmm_make_swap_pte((u64)dslot, true);
        }
    }
    g_stat_out_fail++;
    return 0;
}

int swap_load_page(u64 swap_pte, void *page) {
    if (!page || !vmm_pte_is_swap(swap_pte)) {
        g_stat_in_fail++;
        return -1;
    }
    u64 slot = vmm_swap_slot(swap_pte);
    bool disk = vmm_swap_is_disk(swap_pte);
    if (!disk) {
        if (slot >= g_zram_total || zram_slot_read((u32)slot, page) != 0) {
            g_stat_in_fail++;
            return -1;
        }
    } else {
        if (!g_disk_dev || !g_disk_dev->read || slot >= g_disk_total) {
            g_stat_in_fail++;
            return -1;
        }
        u64 lba = g_disk_start_lba + slot * 8ULL;
        if (g_disk_dev->read(g_disk_dev, lba, 8, page) != 0) {
            g_stat_in_fail++;
            return -1;
        }
    }
    g_stat_swap_in++;
    g_stat_bytes_in += ZRAM_PAGE_SIZE;
    return 0;
}

void swap_pte_get(u64 swap_pte) {
    if (!vmm_pte_is_swap(swap_pte)) return;
    u64 slot = vmm_swap_slot(swap_pte);
    bool disk = vmm_swap_is_disk(swap_pte);
    u64 f = spin_lock_irqsave(&g_swap_lock);
    if (!disk) {
        if (slot < g_zram_total && g_zram_ref[slot] > 0 && g_zram_ref[slot] < 0xFFFEu) g_zram_ref[slot]++;
    } else {
        if (slot < g_disk_total && g_disk_ref[slot] > 0 && g_disk_ref[slot] < 0xFFFEu) g_disk_ref[slot]++;
    }
    g_stat_fork_shared++;
    spin_unlock_irqrestore(&g_swap_lock, f);
}

void swap_pte_put(u64 swap_pte) {
    if (!vmm_pte_is_swap(swap_pte)) return;
    u64 slot = vmm_swap_slot(swap_pte);
    bool disk = vmm_swap_is_disk(swap_pte);
    if (!disk && slot < g_zram_total) {
        bool free_now = false;
        u64 f = spin_lock_irqsave(&g_swap_lock);
        if (g_zram_ref[slot] == 0) {
            /* already freed */
        } else if (g_zram_ref[slot] > 1) {
            g_zram_ref[slot]--;
        } else {
            g_zram_ref[slot] = 0;
            if (g_zram_bitmap) bmp_clr(g_zram_bitmap, (u32)slot);
            if (g_zram_used > 0) g_zram_used--;
            free_now = true;
        }
        spin_unlock_irqrestore(&g_swap_lock, f);
        if (free_now) zram_slot_free((u32)slot);
    } else if (disk && slot < g_disk_total) {
        u64 f = spin_lock_irqsave(&g_swap_lock);
        swap_free_slot_locked(true, (u32)slot);
        spin_unlock_irqrestore(&g_swap_lock, f);
    }
}

int swap_enable_disk(block_device_t *dev, u64 start_lba, u64 sectors) {
    if (!dev || !dev->read || !dev->write || dev->read_only || dev->sector_size != 512) return -1;
    if (start_lba >= dev->sector_count) return -1;
    u64 avail = dev->sector_count - start_lba;
    if (sectors == 0 || sectors > avail) sectors = avail;
    u64 pages = sectors / 8ULL;
    if (pages == 0) return -1;
    if (pages > SWAP_MAX_DISK_SLOTS) pages = SWAP_MAX_DISK_SLOTS;
    if (!g_disk_bitmap) {
        g_disk_bitmap = (u8 *)kmalloc((SWAP_MAX_DISK_SLOTS + 7u) / 8u);
        g_disk_ref = (u16 *)kmalloc(sizeof(u16) * SWAP_MAX_DISK_SLOTS);
        if (!g_disk_bitmap || !g_disk_ref) return -1;
    }
    u64 f = spin_lock_irqsave(&g_swap_lock);
    memset(g_disk_bitmap, 0, (SWAP_MAX_DISK_SLOTS + 7u) / 8u);
    memset(g_disk_ref, 0, sizeof(u16) * SWAP_MAX_DISK_SLOTS);
    g_disk_total = (u32)pages;
    g_disk_used = 0;
    g_disk_dev = dev;
    g_disk_start_lba = start_lba;
    g_disk_sectors = sectors;
    spin_unlock_irqrestore(&g_swap_lock, f);
    kprintf_color(0xFF00FF88, "[SWAP] disk swap enabled on %s lba=%lu slots=%u (%lu MiB)\n",
                  dev->name, start_lba, g_disk_total,
                  (unsigned long)((u64)g_disk_total * 4ULL / 1024ULL));
    return 0;
}

void swap_disable_disk(void) {
    u64 f = spin_lock_irqsave(&g_swap_lock);
    g_disk_dev = NULL;
    g_disk_total = 0;
    g_disk_used = 0;
    spin_unlock_irqrestore(&g_swap_lock, f);
}

int swap_configure_zram_mib(u32 mib) {
    if (mib > 256u) return -1;
    u32 want = mib * 256u; /* 256 x 4 KiB pages = 1 MiB */
    if (want > ZRAM_MAX_SLOTS) want = ZRAM_MAX_SLOTS;
    u64 f = spin_lock_irqsave(&g_swap_lock);
    if (!g_zram_bitmap) {
        spin_unlock_irqrestore(&g_swap_lock, f);
        return -1;
    }
    if (want < g_zram_used) {
        /* Never strand currently allocated swap slots. */
        want = g_zram_used;
    }
    g_zram_total = want;
    spin_unlock_irqrestore(&g_swap_lock, f);
    return 0;
}

bool swap_has_backend(void) {
    return g_zram_bitmap != NULL || g_disk_dev != NULL;
}

u64 swap_note_oom_avoided(u64 pages) {
    return __atomic_add_fetch(&g_stat_oom_avoided, pages, __ATOMIC_RELAXED);
}

void swap_get_stats(swap_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    u64 f = spin_lock_irqsave(&g_swap_lock);
    out->zram_slots_total = g_zram_total;
    out->zram_slots_used = g_zram_used;
    out->disk_slots_total = g_disk_total;
    out->disk_slots_used = g_disk_used;
    spin_unlock_irqrestore(&g_swap_lock, f);
    out->swap_out_pages = g_stat_swap_out;
    out->swap_in_pages = g_stat_swap_in;
    out->swap_out_failures = g_stat_out_fail;
    out->swap_in_failures = g_stat_in_fail;
    out->bytes_out = g_stat_bytes_out;
    out->bytes_in = g_stat_bytes_in;
    out->oom_avoided = g_stat_oom_avoided;
    out->fork_shared_entries = g_stat_fork_shared;
    zram_get_stats(&out->zram);
}

void swap_self_test(void) {
    u8 *src = (u8 *)kmalloc(PAGE_SIZE);
    u8 *dst = (u8 *)kmalloc(PAGE_SIZE);
    if (!src || !dst) {
        if (src) kfree(src);
        if (dst) kfree(dst);
        kpanic("[SWAP] self-test OOM");
    }
    for (u32 i = 0; i < PAGE_SIZE; i++) src[i] = (u8)((i * 7u) ^ (i >> 5));
    memset(dst, 0, PAGE_SIZE);
    u64 pte = swap_store_page(src);
    if (!vmm_pte_is_swap(pte)) kpanic("[SWAP] self-test: store failed");
    if (swap_load_page(pte, dst) != 0 || memcmp(src, dst, PAGE_SIZE) != 0) {
        kpanic("[SWAP] self-test: load mismatch");
    }
    /* Fork-shared reference: second get must keep the slot alive after one put. */
    swap_pte_get(pte);
    swap_pte_put(pte);
    memset(dst, 0, PAGE_SIZE);
    if (swap_load_page(pte, dst) != 0 || memcmp(src, dst, PAGE_SIZE) != 0) {
        kpanic("[SWAP] self-test: refcounted slot lost early");
    }
    swap_pte_put(pte);
    /* Freed slot must be reusable. */
    u64 pte2 = swap_store_page(src);
    if (!vmm_pte_is_swap(pte2)) kpanic("[SWAP] self-test: reuse failed");
    swap_pte_put(pte2);

    swap_stats_t st;
    swap_get_stats(&st);
    kprintf_color(0xFF00FF88,
                  "[SWAP] zram0 swap self-test: PASS (out=%lu in=%lu bytes_stored=%lu compressions=%lu)\n",
                  (unsigned long)st.swap_out_pages, (unsigned long)st.swap_in_pages,
                  (unsigned long)st.zram.bytes_stored, (unsigned long)st.zram.compressions);
    kfree(src);
    kfree(dst);
}
