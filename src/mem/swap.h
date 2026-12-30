/* ============================================================================
 * YamKernel — Swap Core (zram0 compressed swap + optional disk swap)
 * slot allocator with refcounted swap entries (shared across
 * fork), zram0 backend, optional raw block-device swap partition.
 * ============================================================================ */
#ifndef _MEM_SWAP_H
#define _MEM_SWAP_H

#include <nexus/types.h>
#include "../drivers/block/block.h"
#include "../drivers/block/zram.h"

#define SWAP_MAX_DISK_SLOTS 16384u

typedef struct {
    u64 zram_slots_total;
    u64 zram_slots_used;
    u64 disk_slots_total;
    u64 disk_slots_used;
    u64 swap_out_pages;
    u64 swap_in_pages;
    u64 swap_out_failures;
    u64 swap_in_failures;
    u64 bytes_out;
    u64 bytes_in;
    u64 oom_avoided;
    u64 fork_shared_entries;
    zram_stats_t zram;
} swap_stats_t;

void swap_init(void);
void swap_self_test(void);

/* Store one 4 KiB page; returns a non-present swap PTE (0 on failure). */
u64  swap_store_page(const void *page);
/* Load the page referenced by a swap PTE. Returns 0 on success. */
int  swap_load_page(u64 swap_pte, void *page);
/* Reference counting for swap entries copied across fork. */
void swap_pte_get(u64 swap_pte);
void swap_pte_put(u64 swap_pte);
/* Optional disk swap backend (raw block device range). */
int  swap_enable_disk(block_device_t *dev, u64 start_lba, u64 sectors);
void swap_disable_disk(void);
int  swap_configure_zram_mib(u32 mib);
bool swap_has_backend(void);
void swap_get_stats(swap_stats_t *out);
u64  swap_note_oom_avoided(u64 pages);

#endif /* _MEM_SWAP_H */
