/* ============================================================================
 * YamKernel — Physical Memory Manager (Zone-Aware Cell Allocator)
 * v0.3.0: Zone-aware allocation, page descriptors, reference counting,
 *         watermarks, memory pressure detection.
 *
 * Algorithm (preserved from v0.2):
 *   1. Physical memory is divided into regions from Limine memmap
 *   2. Each usable region becomes a root cell
 *   3. When allocating, find smallest free cell >= requested size
 *   4. If too large, split into 4 equal children
 *   5. On free, merge siblings back if all 4 are free
 *
 * New in v0.3:
 *   - Zones (DMA/DMA32/Normal) overlay the cell tree
 *   - Per-page descriptors with refcount for CoW sharing
 *   - Watermarks for OOM detection and memory pressure
 * ============================================================================ */

#include "pmm.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include <limine.h>

/* ---- Cell pool (preserved from v0.2) ---- */
static cell_t cells[CELL_POOL_SIZE];
static u16 cell_count = 0;
static u64 total_mem = 0;
static u64 free_mem = 0;
static u64 hhdm_off = 0;
static spinlock_t pmm_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_PMM, "pmm");
static u16 last_used_cell = 0;

/* Fast O(1) cache of 4 KiB pages carved in 1 MiB (256-page) slabs from the
 * quad-tree so large workloads never exhaust CELL_POOL_SIZE with 4 KiB splits. */
#define PMM_PAGE_CACHE_MARKER 0xFFFEu
#define PMM_PAGE_CACHE_CAP    524288u
static u32 g_page_cache[PMM_PAGE_CACHE_CAP];
static u32 g_page_cache_top = 0;

/* ---- Zone tracking ---- */
static mem_zone_t zones[ZONE_COUNT];

/* ---- Page descriptor array ---- */
static page_t page_array[MAX_PHYS_PAGES];
static u64 max_pfn = 0;    /* Highest page frame number seen */

/* ---- Memory pressure callbacks ---- */
static mem_pressure_cb_t pressure_cbs[MAX_PRESSURE_CBS];
static u32 pressure_cb_count = 0;

/* ---- Helpers ---- */

static inline u64 phys_to_pfn(u64 phys) { return phys >> PAGE_SHIFT; }
static inline u64 pfn_to_phys(u64 pfn)  { return pfn << PAGE_SHIFT; }

static mem_zone_type_t phys_to_zone(u64 phys) {
    if (phys < ZONE_DMA_LIMIT)   return ZONE_DMA;
    if (phys < ZONE_DMA32_LIMIT) return ZONE_DMA32;
    return ZONE_NORMAL;
}

/* ---- Cell pool management ---- */

/* Nodes released by a merge are pushed here and reused by the next split.
 * Without this the pool was a pure bump allocator: split/merge churn burned
 * all 16384 nodes, after which no allocation could ever find a cell again
 * ("no cell for 1 pages" with hundreds of MB reported free). */
static u16 cell_free_list = 0xFFFF;

static void cell_release_node(u16 idx) {
    cells[idx].state = CELL_RESERVED;
    cells[idx].children[0] = cell_free_list;   /* link reused as 'next' */
    cells[idx].children[1] = 0xFFFF;
    cells[idx].children[2] = 0xFFFF;
    cells[idx].children[3] = 0xFFFF;
    cells[idx].parent = 0xFFFF;
    cells[idx].owner = 0;
    cell_free_list = idx;
}

static u16 cell_alloc_node(void) {
    u16 idx;
    if (cell_free_list != 0xFFFF) {
        idx = cell_free_list;
        cell_free_list = cells[idx].children[0];
    } else {
        if (cell_count >= CELL_POOL_SIZE) return 0xFFFF;
        idx = cell_count++;
    }
    cells[idx].children[0] = 0xFFFF;
    cells[idx].children[1] = 0xFFFF;
    cells[idx].children[2] = 0xFFFF;
    cells[idx].children[3] = 0xFFFF;
    cells[idx].parent = 0xFFFF;
    cells[idx].owner = 0;
    cells[idx].state = CELL_FREE;
    return idx;
}

/* ---- Splitting (preserved) ---- */

static bool cell_split(u16 idx) {
    cell_t *c = &cells[idx];
    if (c->state != CELL_FREE) return false;
    if (c->size < PAGE_SIZE * 4) return false;

    u64 child_size = c->size / 4;

    for (int i = 0; i < 4; i++) {
        u16 child = cell_alloc_node();
        if (child == 0xFFFF) {
            /* Roll back: a half-built split would leave orphan children
             * reachable from nowhere while the parent still looks FREE. */
            for (int j = 0; j < i; j++) {
                cell_release_node(c->children[j]);
                c->children[j] = 0xFFFF;
            }
            return false;
        }

        cells[child].base   = c->base + (i * child_size);
        cells[child].size   = child_size;
        cells[child].state  = CELL_FREE;
        cells[child].parent = idx;
        c->children[i] = child;
    }

    c->state = CELL_SPLIT;
    return true;
}

/* ---- Merging (preserved) ---- */

static void cell_try_merge(u16 idx) {
    cell_t *c = &cells[idx];
    if (c->parent == 0xFFFF) return;

    cell_t *parent = &cells[c->parent];
    if (parent->state != CELL_SPLIT) return;

    for (int i = 0; i < 4; i++) {
        if (parent->children[i] == 0xFFFF) return;
        if (cells[parent->children[i]].state != CELL_FREE) return;
    }

    for (int i = 0; i < 4; i++) {
        u16 ch = parent->children[i];
        cell_release_node(ch);
        parent->children[i] = 0xFFFF;
    }
    parent->state = CELL_FREE;

    cell_try_merge(c->parent);
}

/* ---- Find best-fit free cell (with optional zone constraint) ---- */

static u16 find_free_cell_zone(u16 idx, u64 min_size, mem_zone_type_t zone, bool zone_strict) {
    cell_t *c = &cells[idx];

    if (c->state == CELL_FREE) {
        if (c->size >= min_size) {
            if (zone_strict && phys_to_zone(c->base) != zone) {
                return 0xFFFF;
            }
            return idx;
        }
        return 0xFFFF;
    }

    if (c->state == CELL_SPLIT) {
        for (int i = 0; i < 4; i++) {
            if (c->children[i] != 0xFFFF) {
                u16 result = find_free_cell_zone(c->children[i], min_size, zone, zone_strict);
                if (result != 0xFFFF) return result;
            }
        }
    }

    return 0xFFFF;
}

/* find_free_cell is replaced by find_free_cell_zone with zone_strict=false */

/* ---- Zone watermark helpers ---- */

static void zone_update_watermarks(mem_zone_t *z) {
    /* Set watermarks as percentages of total zone pages */
    z->watermark.min  = z->total_pages / 64;   /* ~1.5% */
    z->watermark.low  = z->total_pages / 32;   /* ~3% */
    z->watermark.high = z->total_pages / 16;   /* ~6% */
    /* Ensure minimums */
    if (z->watermark.min < 4)  z->watermark.min  = 4;
    if (z->watermark.low < 8)  z->watermark.low  = 8;
    if (z->watermark.high < 16) z->watermark.high = 16;
}

static void check_pressure(mem_zone_type_t zone_type) {
    mem_zone_t *z = &zones[zone_type];
    if (z->free_pages <= z->watermark.low) {
        for (u32 i = 0; i < pressure_cb_count; i++) {
            if (pressure_cbs[i]) {
                pressure_cbs[i](zone_type, z->free_pages);
            }
        }
    }
}

/* ---- Initialize page descriptors for a range ---- */

static void init_page_descriptors(u64 base, u64 size, bool usable) {
    u64 start_pfn = phys_to_pfn(base);
    u64 end_pfn = phys_to_pfn(base + size);

    for (u64 pfn = start_pfn; pfn < end_pfn && pfn < MAX_PHYS_PAGES; pfn++) {
        page_array[pfn].refcount = 0;
        page_array[pfn].flags = usable ? 0 : PAGE_FLAG_RESERVED;
        page_array[pfn].zone = (u16)phys_to_zone(pfn_to_phys(pfn));
        page_array[pfn].order = 0;
        page_array[pfn].owner = 0;
        page_array[pfn].lru_next = NULL;
        page_array[pfn].lru_prev = NULL;

        if (pfn > max_pfn) max_pfn = pfn;
    }
}

static void pmm_add_usable_subrange(u64 base, u64 end) {
    while (end > base && (end - base) >= PAGE_SIZE) {
        u64 size = end - base;
        u64 chunk_size = PAGE_SIZE;
        while (chunk_size * 4 <= size) {
            chunk_size *= 4;
        }

        u16 idx = cell_alloc_node();
        if (idx == 0xFFFF) break;

        cells[idx].base  = base;
        cells[idx].size  = chunk_size;
        cells[idx].state = CELL_FREE;
        total_mem += chunk_size;
        free_mem  += chunk_size;

        mem_zone_type_t cell_zone = phys_to_zone(base);
        u64 pages_in_chunk = chunk_size / PAGE_SIZE;
        zones[cell_zone].total_pages += pages_in_chunk;
        zones[cell_zone].free_pages  += pages_in_chunk;

        base += chunk_size;
    }
}

/* ---- Public API ---- */

void pmm_init(void *memmap_response, u64 hhdm_offset) {
    hhdm_off = hhdm_offset;
    memset(cells, 0, sizeof(cells));
    memset(page_array, 0, sizeof(page_array));
    memset(zones, 0, sizeof(zones));
    cell_count = 0;
    cell_free_list = 0xFFFF;
    last_used_cell = 0;
    g_page_cache_top = 0;
    total_mem = 0;
    free_mem = 0;
    max_pfn = 0;

    /* Initialize zones */
    zones[ZONE_DMA].type   = ZONE_DMA;
    zones[ZONE_DMA].start  = 0;
    zones[ZONE_DMA].end    = ZONE_DMA_LIMIT;

    zones[ZONE_DMA32].type  = ZONE_DMA32;
    zones[ZONE_DMA32].start = ZONE_DMA_LIMIT;
    zones[ZONE_DMA32].end   = ZONE_DMA32_LIMIT;

    zones[ZONE_NORMAL].type  = ZONE_NORMAL;
    zones[ZONE_NORMAL].start = ZONE_DMA32_LIMIT;
    zones[ZONE_NORMAL].end   = ~0ULL;

    struct limine_memmap_response *mmap = (struct limine_memmap_response *)memmap_response;

    kprintf_color(0xFF00DDFF, "[PMM] Zone-Aware Cell Allocator initializing...\n");
    kprintf("[PMM] Memory map entries: %lu\n", mmap->entry_count);

    for (u64 i = 0; i < mmap->entry_count; i++) {
        struct limine_memmap_entry *entry = mmap->entries[i];
        const char *type_str = "Unknown";

        switch (entry->type) {
            case LIMINE_MEMMAP_USABLE:
                type_str = "Usable";
                break;
            case LIMINE_MEMMAP_RESERVED:
                type_str = "Reserved";
                break;
            case LIMINE_MEMMAP_ACPI_RECLAIMABLE:
                type_str = "ACPI Reclaimable";
                break;
            case LIMINE_MEMMAP_BOOTLOADER_RECLAIMABLE:
                type_str = "Bootloader Reclaimable";
                break;
            case LIMINE_MEMMAP_KERNEL_AND_MODULES:
                type_str = "Kernel";
                break;
            case LIMINE_MEMMAP_FRAMEBUFFER:
                type_str = "Framebuffer";
                break;
            default:
                break;
        }

        kprintf("  [%lu] 0x%lx - 0x%lx (%lu KB) %s\n",
                i, entry->base, entry->base + entry->length,
                entry->length / 1024, type_str);

        /* Initialize page descriptors for all regions */
        bool usable = (entry->type == LIMINE_MEMMAP_USABLE);
        init_page_descriptors(entry->base, entry->length, usable);

        if (entry->type == LIMINE_MEMMAP_USABLE && entry->length >= PAGE_SIZE) {
            u64 base = (entry->base + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
            u64 end  = (entry->base + entry->length) & ~(PAGE_SIZE - 1);
            /* Split at zone boundaries so no root cell straddles two zones. */
            static const u64 bounds[] = { ZONE_DMA_LIMIT, ZONE_DMA32_LIMIT };
            u64 cur = base;
            for (u32 b = 0; b < 2 && cur < end; b++) {
                if (cur < bounds[b] && end > bounds[b]) {
                    pmm_add_usable_subrange(cur, bounds[b]);
                    cur = bounds[b];
                }
            }
            if (cur < end) {
                pmm_add_usable_subrange(cur, end);
            }
        }
    }

    /* Calculate watermarks for each zone */
    for (int z = 0; z < ZONE_COUNT; z++) {
        zone_update_watermarks(&zones[z]);
    }

    kprintf_color(0xFF00FF88, "[PMM] Total usable: %lu MB (%lu pages)\n",
                  total_mem / (1024 * 1024), total_mem / PAGE_SIZE);
    kprintf_color(0xFF00FF88, "[PMM] Cell nodes used: %u / %u\n",
                  cell_count, CELL_POOL_SIZE);
    kprintf_color(0xFF00DDFF, "[PMM] Zones:\n");
    for (int z = 0; z < ZONE_COUNT; z++) {
        const char *zn[] = { "DMA", "DMA32", "Normal" };
        kprintf("  [%s] %lu pages total, %lu free | WM min=%lu low=%lu high=%lu\n",
                zn[z], zones[z].total_pages, zones[z].free_pages,
                zones[z].watermark.min, zones[z].watermark.low, zones[z].watermark.high);
    }
    kprintf_color(0xFF00FF88, "[PMM] Page descriptors: max PFN = %lu\n", max_pfn);
}

/* ---- Diagnostics: dump the cell tree state on allocation failure ---- */

static void pmm_debug_dump_cells(u64 req_size) {
    u32 n_free = 0, n_used = 0, n_split = 0, n_res = 0, n_root_free = 0;
    u64 largest_free = 0;
    for (u16 i = 0; i < cell_count; i++) {
        switch (cells[i].state) {
            case CELL_FREE:
                n_free++;
                if (cells[i].size > largest_free) largest_free = cells[i].size;
                if (cells[i].parent == 0xFFFF) n_root_free++;
                break;
            case CELL_USED:    n_used++;  break;
            case CELL_SPLIT:   n_split++; break;
            default:           n_res++;   break;
        }
    }
    kprintf_color(0xFFFF3333,
                  "[PMM] dump: req=%lu cells=%u free=%u used=%u split=%u res=%u "
                  "root_free=%u largest_free=%luKB free_mem=%luKB\n",
                  req_size / PAGE_SIZE, cell_count, n_free, n_used, n_split, n_res,
                  n_root_free, largest_free / 1024, free_mem / 1024);
    const char *zn[] = { "DMA", "DMA32", "Normal" };
    for (int z = 0; z < ZONE_COUNT; z++) {
        kprintf_color(0xFFFF3333, "[PMM] dump zone %s: free_pages=%lu allocs=%lu\n",
                      zn[z], zones[z].free_pages, zones[z].alloc_count);
    }
}

/* ---- Core allocation (zone-aware internal) ---- */

static u64 pmm_alloc_cell_locked(u64 count, mem_zone_type_t preferred_zone,
                                 bool zone_strict, u64 *got_pages_out) {
    u64 req_size = count * PAGE_SIZE;
    u64 result = 0;
    u64 alloc_pages = 0;

    int max_pass = zone_strict ? 1 : 2;
    for (int pass = 0; pass < max_pass && !result; pass++) {
        for (u16 i = 0; i < cell_count; i++) {
            u16 idx = (last_used_cell + i) % cell_count;
            if (cells[idx].parent != 0xFFFF || cells[idx].state == CELL_RESERVED) continue;
            if (!zone_strict && pass == 0 && phys_to_zone(cells[idx].base) == ZONE_DMA) continue;

            u16 found = find_free_cell_zone(idx, req_size, preferred_zone, zone_strict);
            if (found == 0xFFFF) continue;

            bool split_exhausted = false;
            while (cells[found].size / 4 >= req_size && cells[found].size >= PAGE_SIZE * 4) {
                if (!cell_split(found)) {
                    split_exhausted = true;
                    break;
                }
                found = cells[found].children[0];
            }
            if (split_exhausted && cells[found].size >= req_size * 4) {
                continue;
            }

            cells[found].state = CELL_USED;
            free_mem -= cells[found].size;
            result = cells[found].base;
            last_used_cell = idx;

            /* Account zone free_pages strictly on leaf CELL_FREE -> CELL_USED transition. */
            mem_zone_type_t z = phys_to_zone(result);
            alloc_pages = cells[found].size / PAGE_SIZE;
            if (zones[z].free_pages < alloc_pages) {
                kprintf_color(0xFFFF3333, "[PMM] [ FAIL ] zone %d free_pages underflow (%lu < %lu)\n",
                              (int)z, zones[z].free_pages, alloc_pages);
                zones[z].free_pages = 0;
            } else {
                zones[z].free_pages -= alloc_pages;
            }
            zones[z].alloc_count++;

            /* Set page descriptors */
            u64 start_pfn = phys_to_pfn(result);
            for (u64 p = 0; p < alloc_pages && (start_pfn + p) < MAX_PHYS_PAGES; p++) {
                page_array[start_pfn + p].refcount = 1;
                page_array[start_pfn + p].flags &= ~PAGE_FLAG_RESERVED;
                page_array[start_pfn + p].order = 0;
                page_array[start_pfn + p].cell_idx = found;
            }

            break;
        }
    }

    if (got_pages_out) *got_pages_out = alloc_pages;
    return result;
}

static bool pmm_page_cache_refill_locked(mem_zone_type_t preferred_zone) {
    static const u64 slab_sizes[5] = { 256, 64, 16, 4, 1 };
    for (u32 s = 0; s < 5; s++) {
        u64 got_pages = 0;
        u64 base = pmm_alloc_cell_locked(slab_sizes[s], preferred_zone, false, &got_pages);
        if (!base || got_pages == 0) continue;

        u64 start_pfn = phys_to_pfn(base);
        if (start_pfn + got_pages <= MAX_PHYS_PAGES &&
            g_page_cache_top + got_pages <= PMM_PAGE_CACHE_CAP) {
            mem_zone_type_t z = phys_to_zone(base);
            free_mem += got_pages * PAGE_SIZE;
            zones[z].free_pages += got_pages;
            if (zones[z].alloc_count > 0) zones[z].alloc_count--;

            for (u64 p = got_pages; p > 0; p--) {
                u64 pfn = start_pfn + (p - 1);
                page_array[pfn].cell_idx = PMM_PAGE_CACHE_MARKER;
                page_array[pfn].refcount = 0;
                page_array[pfn].flags &= ~PAGE_FLAG_RESERVED;
                page_array[pfn].order = 0;
                g_page_cache[g_page_cache_top++] = (u32)pfn;
            }
            return true;
        }

        if (slab_sizes[s] == 1 && got_pages == 1 && start_pfn < MAX_PHYS_PAGES) {
            return false;
        }
    }
    return false;
}

static u64 pmm_alloc_pages_internal(u64 count, mem_zone_type_t preferred_zone, bool zone_strict) {
    u64 req_size = count * PAGE_SIZE;
    u64 result = 0;

    u64 f = spin_lock_irqsave(&pmm_lock);

    if (count == 1 && !zone_strict) {
        if (g_page_cache_top == 0) {
            (void)pmm_page_cache_refill_locked(preferred_zone);
        }
        if (g_page_cache_top > 0) {
            u64 pfn = (u64)g_page_cache[--g_page_cache_top];
            result = pfn_to_phys(pfn);
            page_array[pfn].refcount = 1;
            page_array[pfn].flags &= ~PAGE_FLAG_RESERVED;
            page_array[pfn].order = 0;
            if (free_mem >= PAGE_SIZE) free_mem -= PAGE_SIZE;
            mem_zone_type_t z = phys_to_zone(result);
            if (zones[z].free_pages > 0) zones[z].free_pages--;
            zones[z].alloc_count++;
        }
    } else {
        result = pmm_alloc_cell_locked(count, preferred_zone, zone_strict, NULL);
    }

    spin_unlock_irqrestore(&pmm_lock, f);

    if (!result) {
        /* If zone-strict failed, try fallback to any zone */
        if (zone_strict) {
            return pmm_alloc_pages_internal(count, preferred_zone, false);
        }
        pmm_debug_dump_cells(req_size);
        kprintf_color(0xFFFF3333, "[PMM] ALLOC FAILED: no cell for %lu pages\n", count);
    } else {
        /* Check memory pressure after allocation */
        check_pressure(phys_to_zone(result));
    }

    return result;
}

u64 pmm_alloc_page(void) {
    return pmm_alloc_pages_internal(1, ZONE_NORMAL, false);
}

u64 pmm_alloc_pages(u64 count) {
    return pmm_alloc_pages_internal(count, ZONE_NORMAL, false);
}

u64 pmm_alloc_page_zone(mem_zone_type_t zone) {
    return pmm_alloc_pages_internal(1, zone, true);
}

u64 pmm_alloc_pages_zone(u64 count, mem_zone_type_t zone) {
    return pmm_alloc_pages_internal(count, zone, true);
}

void pmm_free_page(u64 phys_addr) {
    pmm_free_pages(phys_addr, 1);
}

void pmm_free_pages(u64 phys_addr, u64 count) {
    (void)count;
    u64 f = spin_lock_irqsave(&pmm_lock);

    u16 match = 0xFFFF;
    u64 lookup_pfn = phys_to_pfn(phys_addr);
    if (lookup_pfn < MAX_PHYS_PAGES && page_array[lookup_pfn].cell_idx == PMM_PAGE_CACHE_MARKER) {
        if (page_array[lookup_pfn].refcount > 1) {
            page_array[lookup_pfn].refcount--;
            spin_unlock_irqrestore(&pmm_lock, f);
            return;
        }
        page_array[lookup_pfn].refcount = 0;
        page_array[lookup_pfn].flags = 0;
        page_array[lookup_pfn].owner = 0;
        if (g_page_cache_top < PMM_PAGE_CACHE_CAP) {
            g_page_cache[g_page_cache_top++] = (u32)lookup_pfn;
            free_mem += PAGE_SIZE;
            zones[phys_to_zone(phys_addr)].free_pages += 1;
        }
        spin_unlock_irqrestore(&pmm_lock, f);
        return;
    }
    if (lookup_pfn < MAX_PHYS_PAGES) {
        u16 hint = page_array[lookup_pfn].cell_idx;
        if (hint < cell_count && cells[hint].base == phys_addr && cells[hint].state == CELL_USED) {
            match = hint;
        }
    }
    if (match == 0xFFFF) {
        for (u16 k = 0; k < cell_count; k++) {
            if (cells[k].base == phys_addr && cells[k].state == CELL_USED) {
                match = k;
                break;
            }
        }
    }
    if (match != 0xFFFF) {
        u16 i = match;
        {
            /* Check refcount — only free if refcount reaches 0 */
            u64 pfn = phys_to_pfn(phys_addr);
            if (pfn < MAX_PHYS_PAGES && page_array[pfn].refcount > 1) {
                page_array[pfn].refcount--;
                spin_unlock_irqrestore(&pmm_lock, f);
                return;
            }

            cells[i].state = CELL_FREE;
            cells[i].owner = 0;
            u64 freed_pages = cells[i].size / PAGE_SIZE;
            free_mem += cells[i].size;

            /* Update zone */
            mem_zone_type_t z = phys_to_zone(phys_addr);
            zones[z].free_pages += freed_pages;

            /* Clear page descriptors */
            u64 start_pfn = phys_to_pfn(phys_addr);
            for (u64 p = 0; p < freed_pages && (start_pfn + p) < MAX_PHYS_PAGES; p++) {
                page_array[start_pfn + p].refcount = 0;
                page_array[start_pfn + p].flags = 0;
                page_array[start_pfn + p].owner = 0;
            }

            cell_try_merge(i);
            spin_unlock_irqrestore(&pmm_lock, f);
            return;
        }
    }
    spin_unlock_irqrestore(&pmm_lock, f);
}

/* ---- Page descriptor access ---- */

page_t *pmm_get_page(u64 phys_addr) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn >= MAX_PHYS_PAGES) return NULL;
    return &page_array[pfn];
}

void pmm_page_ref(u64 phys_addr) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn >= MAX_PHYS_PAGES) return;
    __atomic_add_fetch(&page_array[pfn].refcount, 1, __ATOMIC_ACQ_REL);
}

bool pmm_page_unref(u64 phys_addr) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn >= MAX_PHYS_PAGES) return false;
    u32 old = __atomic_sub_fetch(&page_array[pfn].refcount, 1, __ATOMIC_ACQ_REL);
    if (old == 0) {
        /* Refcount hit zero — page can be freed */
        pmm_free_page(phys_addr);
        return true;
    }
    return false;
}

u32 pmm_page_refcount(u64 phys_addr) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn >= MAX_PHYS_PAGES) return 0;
    return __atomic_load_n(&page_array[pfn].refcount, __ATOMIC_ACQUIRE);
}

/* ---- Page flags ---- */

void pmm_page_set_flags(u64 phys_addr, u32 flags) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn >= MAX_PHYS_PAGES) return;
    __atomic_or_fetch(&page_array[pfn].flags, flags, __ATOMIC_ACQ_REL);
}

void pmm_page_clear_flags(u64 phys_addr, u32 flags) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn >= MAX_PHYS_PAGES) return;
    __atomic_and_fetch(&page_array[pfn].flags, ~flags, __ATOMIC_ACQ_REL);
}

bool pmm_page_has_flag(u64 phys_addr, u32 flag) {
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn >= MAX_PHYS_PAGES) return false;
    return (__atomic_load_n(&page_array[pfn].flags, __ATOMIC_ACQUIRE) & flag) != 0;
}

/* ---- Memory pressure ---- */

void pmm_register_pressure_cb(mem_pressure_cb_t cb) {
    if (pressure_cb_count < MAX_PRESSURE_CBS) {
        pressure_cbs[pressure_cb_count++] = cb;
    }
}

bool pmm_is_low_memory(void) {
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zones[z].total_pages > 0 && zones[z].free_pages <= zones[z].watermark.low) {
            return true;
        }
    }
    return false;
}

bool pmm_is_oom(void) {
    /* OOM if ALL zones with pages are below min watermark */
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zones[z].total_pages > 0 && zones[z].free_pages > zones[z].watermark.min) {
            return false;
        }
    }
    return true;
}

/* ---- Ownership ---- */

void pmm_set_owner(u64 phys_addr, yam_node_id_t owner) {
    for (u16 i = 0; i < cell_count; i++) {
        if (cells[i].base == phys_addr && cells[i].state == CELL_USED) {
            cells[i].owner = owner;
            return;
        }
    }
    /* Also set in page descriptor */
    u64 pfn = phys_to_pfn(phys_addr);
    if (pfn < MAX_PHYS_PAGES) {
        page_array[pfn].owner = owner;
    }
}

u64 pmm_total_memory(void) { return total_mem; }
u64 pmm_free_memory(void)  { return free_mem; }

const mem_zone_t *pmm_get_zone(mem_zone_type_t zone) {
    if (zone >= ZONE_COUNT) return NULL;
    return &zones[zone];
}

void pmm_print_stats(void) {
    kprintf_color(0xFF00DDFF, "\n[PMM] === Memory Statistics ===\n");
    kprintf("  Total: %lu MB | Free: %lu MB (%lu%%)\n",
            total_mem / (1024*1024), free_mem / (1024*1024),
            total_mem > 0 ? (free_mem * 100) / total_mem : 0);
    const char *zn[] = { "DMA", "DMA32", "Normal" };
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zones[z].total_pages == 0) continue;
        kprintf("  [%s] %lu/%lu pages free (%lu allocs) | pressure=%s\n",
                zn[z], zones[z].free_pages, zones[z].total_pages,
                zones[z].alloc_count,
                zones[z].free_pages <= zones[z].watermark.min ? "OOM" :
                zones[z].free_pages <= zones[z].watermark.low ? "LOW" : "OK");
    }
}

/* ---- Zone audit invariant ---- */

static bool pmm_audit_walk(u16 idx, u32 depth, u64 *leaf_free, u64 *leaf_used,
                           u64 *sum_free_bytes, u64 *sum_used_bytes) {
    if (idx >= cell_count || depth >= 32) return false;
    cell_t *c = &cells[idx];

    if (c->state == CELL_SPLIT) {
        u64 child_size = c->size / 4;
        for (int i = 0; i < 4; i++) {
            u16 ch = c->children[i];
            if (ch >= cell_count) return false;
            if (cells[ch].parent != idx) return false;
            if (cells[ch].size != child_size) return false;
            if (cells[ch].base != c->base + (u64)i * child_size) return false;
            if (!pmm_audit_walk(ch, depth + 1, leaf_free, leaf_used,
                                sum_free_bytes, sum_used_bytes)) {
                return false;
            }
        }
        return true;
    }

    if (c->size < PAGE_SIZE || (c->size & (PAGE_SIZE - 1)) != 0) return false;
    mem_zone_type_t z_lo = phys_to_zone(c->base);
    mem_zone_type_t z_hi = phys_to_zone(c->base + c->size - 1);
    if (z_lo != z_hi) return false;

    u64 pages = c->size / PAGE_SIZE;
    if (c->state == CELL_FREE) {
        leaf_free[z_lo] += pages;
        *sum_free_bytes += c->size;
        return true;
    }
    if (c->state == CELL_USED) {
        leaf_used[z_lo] += pages;
        *sum_used_bytes += c->size;
        return true;
    }
    return false;
}

bool pmm_audit_zones(void) {
    u64 leaf_free[ZONE_COUNT] = { 0, 0, 0 };
    u64 leaf_used[ZONE_COUNT] = { 0, 0, 0 };
    u64 sum_free_bytes = 0;
    u64 sum_used_bytes = 0;
    bool ok = true;

    u64 f = spin_lock_irqsave(&pmm_lock);
    for (u16 i = 0; i < cell_count; i++) {
        if (cells[i].parent == 0xFFFF && cells[i].state != CELL_RESERVED) {
            if (!pmm_audit_walk(i, 0, leaf_free, leaf_used,
                                &sum_free_bytes, &sum_used_bytes)) {
                ok = false;
                break;
            }
        }
    }
    if (ok) {
        for (u32 c = 0; c < g_page_cache_top; c++) {
            u64 pfn = (u64)g_page_cache[c];
            if (pfn >= MAX_PHYS_PAGES ||
                page_array[pfn].cell_idx != PMM_PAGE_CACHE_MARKER ||
                page_array[pfn].refcount != 0) {
                ok = false;
                break;
            }
            mem_zone_type_t cz = phys_to_zone(pfn_to_phys(pfn));
            if (leaf_used[cz] == 0 || sum_used_bytes < PAGE_SIZE) {
                ok = false;
                break;
            }
            leaf_used[cz]--;
            leaf_free[cz]++;
            sum_used_bytes -= PAGE_SIZE;
            sum_free_bytes += PAGE_SIZE;
        }
    }
    u64 rep_free_bytes = free_mem;
    u64 rep_total_bytes = total_mem;
    mem_zone_t rep_zones[ZONE_COUNT];
    for (int z = 0; z < ZONE_COUNT; z++) rep_zones[z] = zones[z];
    spin_unlock_irqrestore(&pmm_lock, f);

    for (int z = 0; z < ZONE_COUNT; z++) {
        if (leaf_free[z] != rep_zones[z].free_pages ||
            leaf_free[z] + leaf_used[z] != rep_zones[z].total_pages) {
            kprintf_color(0xFFFF3333,
                          "[PMM] [ FAIL ] audit zone %d: leaf_free=%lu rep_free=%lu leaf_total=%lu rep_total=%lu\n",
                          z, leaf_free[z], rep_zones[z].free_pages,
                          leaf_free[z] + leaf_used[z], rep_zones[z].total_pages);
            ok = false;
        }
    }
    if (sum_free_bytes != rep_free_bytes ||
        sum_free_bytes + sum_used_bytes != rep_total_bytes) {
        kprintf_color(0xFFFF3333,
                      "[PMM] [ FAIL ] audit bytes: sum_free=%lu rep_free=%lu sum_total=%lu rep_total=%lu\n",
                      sum_free_bytes, rep_free_bytes,
                      sum_free_bytes + sum_used_bytes, rep_total_bytes);
        ok = false;
    }
    return ok;
}

/* ---- Self-test ---- */

void pmm_self_test(void) {
    kprintf_color(0xFFFFDD00, "\n[PMM] === Zone-Aware Cell Allocator Self-Test ===\n");

    bool init_audit = pmm_audit_zones();
    kprintf("[PMM] Test 0 - Initial zone audit: %s\n", init_audit ? "PASS" : "[ FAIL ]");

    u64 free_before = free_mem;
    u64 zone_free_before[ZONE_COUNT];
    for (int z = 0; z < ZONE_COUNT; z++) zone_free_before[z] = zones[z].free_pages;

    /* Test 1: Basic allocation */
    u64 p1 = pmm_alloc_page();
    kprintf("[PMM] Test 1 - Alloc page: 0x%lx %s\n", p1, p1 ? "PASS" : "FAIL");

    /* Test 2: Different page */
    u64 p2 = pmm_alloc_page();
    kprintf("[PMM] Test 2 - Alloc page: 0x%lx %s\n", p2,
            (p2 && p2 != p1) ? "PASS" : "FAIL");

    /* Test 3: Refcount check */
    u32 rc = pmm_page_refcount(p1);
    kprintf("[PMM] Test 3 - Refcount(p1): %u %s\n", rc, rc == 1 ? "PASS" : "FAIL");

    /* Test 4: Ref increment */
    pmm_page_ref(p1);
    rc = pmm_page_refcount(p1);
    kprintf("[PMM] Test 4 - After ref: %u %s\n", rc, rc == 2 ? "PASS" : "FAIL");

    /* Test 5: Unref (should not free — still refcount=1) */
    pmm_page_unref(p1);
    rc = pmm_page_refcount(p1);
    kprintf("[PMM] Test 5 - After unref: %u %s\n", rc, rc == 1 ? "PASS" : "FAIL");

    /* Test 6: Free */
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
    kprintf("[PMM] Test 8 - Flags: dirty=%d lru=%d %s\n",
            has_dirty, has_lru, (has_dirty && has_lru) ? "PASS" : "FAIL");
    pmm_page_clear_flags(p3, PAGE_FLAG_DIRTY);
    has_dirty = pmm_page_has_flag(p3, PAGE_FLAG_DIRTY);
    kprintf("[PMM] Test 8b - Clear dirty: %s\n", !has_dirty ? "PASS" : "FAIL");
    pmm_free_page(p3);

    /* Test 9: 1,000 random split/merge cycles across ZONE_DMA and ZONE_DMA32 */
    u64 slots[64];
    u64 slot_pages[64];
    memset(slots, 0, sizeof(slots));
    memset(slot_pages, 0, sizeof(slot_pages));
    u32 rng = 0x9E3779B9u;
    bool stress_ok = init_audit;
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
    if (!pmm_audit_zones()) stress_ok = false;

    bool zero_drift = (free_mem == free_before);
    for (int z = 0; z < ZONE_COUNT; z++) {
        if (zones[z].free_pages != zone_free_before[z]) zero_drift = false;
    }
    kprintf_color((stress_ok && zero_drift) ? 0xFF00FF88 : 0xFFFF3333,
                  "[PMM] Zone audit 1000-cycle stress: %s\n",
                  (stress_ok && zero_drift) ? "PASS" : "[ FAIL ]");

    /* Test 10: Memory consistency */
    kprintf("[PMM] Test 9 - Free mem restored: %s\n",
            zero_drift ? "PASS" : "[ FAIL ]");

    /* Test 11: Pressure detection */
    kprintf("[PMM] Test 10 - Low memory: %s | OOM: %s\n",
            pmm_is_low_memory() ? "YES" : "NO",
            pmm_is_oom() ? "YES" : "NO");

    pmm_print_stats();
    kprintf_color(0xFF00FF88, "[PMM] Zone-Aware self-test: %s\n\n",
                  (stress_ok && zero_drift) ? "PASS" : "[ FAIL ]");
}
