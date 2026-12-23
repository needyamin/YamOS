/* ============================================================================
 * YamKernel — Unified Radix File Page Cache, Async Writeback & Clean Reclaim
 * Phase 4: XArray/64-ary radix tree (address_space), Active/Inactive LRU,
 *          background dirty writeback, and pressure-driven clean page eviction.
 * ============================================================================ */

#ifndef _MEM_RECLAIM_H
#define _MEM_RECLAIM_H

#include <nexus/types.h>
#include "pmm.h"
#include "../lib/spinlock.h"
#include "../drivers/block/block.h"

struct file;

#define RADIX_BITS 6
#define RADIX_SIZE (1u << RADIX_BITS) /* 64 slots per node */
#define RADIX_MASK (RADIX_SIZE - 1u)

typedef struct radix_node {
    u8    height;
    u8    count;
    u8    _pad[6];
    void *slots[RADIX_SIZE];
} radix_node_t;

typedef struct radix_tree {
    radix_node_t *root;
    u64           max_index;
} radix_tree_t;

struct address_space;

typedef int (*as_readpage_fn)(struct address_space *as, u64 pgoff, page_t *page);
typedef int (*as_writepage_fn)(struct address_space *as, u64 pgoff, page_t *page);

typedef struct address_space {
    u64                   inode_key;
    radix_tree_t          page_tree;
    u64                   nr_pages;
    u64                   nr_dirty;
    usize                 file_size;
    spinlock_t            lock;
    as_readpage_fn        readpage;
    as_writepage_fn       writepage;
    block_device_t       *bdev;
    int                   mount_idx;
    char                  path[256];
    volatile u32          refcount;
    bool                  active;
    struct address_space *hash_next;
} address_space_t;

typedef struct {
    u64 cached_pages;
    u64 active_pages;
    u64 inactive_pages;
    u64 dirty_pages;
    u64 hits;
    u64 misses;
    u64 evictions;
    u64 writebacks;
    /* Phase 8 t1: MGLRU + PSI/page-cache telemetry */
    u64 mglru_aged;
    u64 mglru_evictions;
    u64 mglru_gen_pages[4];
    u64 hit_rate_permille;
    u64 fragmentation_pct;
} pagecache_stats_t;

void             pagecache_init(void);
void             pagecache_start_daemon(void);

address_space_t *pagecache_get_file_as(int mount_idx, const char *path,
                                       as_readpage_fn rd, as_writepage_fn wr,
                                       usize file_size);
address_space_t *pagecache_get_bdev_as(block_device_t *dev,
                                       as_readpage_fn rd, as_writepage_fn wr);
address_space_t *pagecache_get_as(address_space_t *as);
void             pagecache_put_as(address_space_t *as);

page_t          *pagecache_find_get_page(address_space_t *as, u64 pgoff);
page_t          *pagecache_get_or_read(address_space_t *as, u64 pgoff, bool *hit_out);
void             pagecache_mark_dirty(address_space_t *as, page_t *pg);
void             pagecache_mark_accessed(page_t *pg);

int              pagecache_writeback_as(address_space_t *as);
int              pagecache_writeback_all(void);
void             pagecache_invalidate_as(address_space_t *as);
void             pagecache_invalidate_file(int mount_idx, const char *path);

u64              reclaim_shrink(u64 target_pages);
u64              mglru_age(void);
void             pagecache_get_stats(pagecache_stats_t *out);
void             reclaim_self_test(void);

#endif /* _MEM_RECLAIM_H */
