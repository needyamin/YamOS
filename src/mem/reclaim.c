/* ============================================================================
 * YamKernel — Unified Radix File Page Cache, Async Writeback & Clean Reclaim
 * Phase 4:
 *   - 64-ary XArray/Radix tree per address_space (file & block device unified)
 *   - Two-list Active/Inactive second-chance LRU for clean page eviction
 *   - Asynchronous dirty writeback daemon + pressure-triggered shrink
 * ============================================================================ */

#include "reclaim.h"
#include "pmm.h"
#include "vmm.h"
#include "swap.h"
#include "oom.h"
#include "slab.h"
#include "heap.h"
#include "../fs/vfs.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../sched/sched.h"
#include "../sched/wait.h"

#define AS_HASH_BUCKETS 128u
#define MAX_SHRINK_BATCH 32u
#define MAX_WRITEBACK_BATCH 32u

static kmem_cache_t *g_radix_node_cache = NULL;
static kmem_cache_t *g_as_cache = NULL;

static address_space_t *g_as_buckets[AS_HASH_BUCKETS];
static spinlock_t g_as_hash_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_PAGECACHE, "as_hash");

/* Two-list Active / Inactive LRU */
static page_t *g_active_head   = NULL;
static page_t *g_active_tail   = NULL;
static page_t *g_inactive_head = NULL;
static page_t *g_inactive_tail = NULL;
static u64     g_active_count   = 0;
static u64     g_inactive_count = 0;
static spinlock_t g_reclaim_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_RECLAIM, "reclaim_lru");

/* Telemetry */
static u64 g_stat_hits       = 0;
static u64 g_stat_misses     = 0;
static u64 g_stat_evictions  = 0;
static u64 g_stat_writebacks = 0;
static u64 g_stat_dirty      = 0;
static u64 g_lru_clock       = 0;
static bool g_daemon_started = false;
static u64 g_stat_mglru_aged = 0;
static u64 g_stat_mglru_evictions = 0;
static u64 g_mglru_cycles = 0;

static inline u8 mglru_page_gen(const page_t *pg) {
    return (u8)((pg->flags & PAGE_GEN_MASK) >> PAGE_GEN_SHIFT);
}
static inline void mglru_set_gen(page_t *pg, u8 gen) {
    if (gen >= MGLRU_NR_GENS) gen = MGLRU_NR_GENS - 1;
    pg->flags = (pg->flags & ~PAGE_GEN_MASK) | ((u32)gen << PAGE_GEN_SHIFT);
}

/* ---- FNV-1a Keying ---- */
static u64 fnv1a_file_key(int mount_idx, const char *path) {
    u64 h = 14695981039346656037ULL ^ (u64)(u32)mount_idx;
    h *= 1099511628211ULL;
    if (path) {
        for (const char *p = path; *p; p++) {
            h ^= (u8)*p;
            h *= 1099511628211ULL;
        }
    }
    return h | (1ULL << 63);
}

static u64 fnv1a_bdev_key(const block_device_t *dev) {
    u64 h = (u64)(uintptr_t)dev;
    return h & ~(1ULL << 63);
}

/* ---- 64-ary Radix Tree ---- */

static inline u64 radix_max_for_height(u8 height) {
    if (height == 0) return 0;
    if (height >= 11) return ~0ULL;
    return (1ULL << (height * RADIX_BITS)) - 1ULL;
}

static radix_node_t *radix_alloc_node(u8 height) {
    radix_node_t *n = g_radix_node_cache ?
        (radix_node_t *)kmem_cache_alloc(g_radix_node_cache) :
        (radix_node_t *)kmalloc(sizeof(radix_node_t));
    if (!n) return NULL;
    memset(n, 0, sizeof(*n));
    n->height = height;
    return n;
}

static void radix_free_node(radix_node_t *n) {
    if (!n) return;
    if (g_radix_node_cache) kmem_cache_free(g_radix_node_cache, n);
    else kfree(n);
}

static page_t *radix_lookup(const radix_tree_t *tree, u64 index) {
    if (!tree || !tree->root) return NULL;
    if (index > tree->max_index) return NULL;
    radix_node_t *cur = tree->root;
    while (cur && cur->height > 1) {
        u32 shift = (u32)(cur->height - 1) * RADIX_BITS;
        u32 slot = (u32)((index >> shift) & RADIX_MASK);
        cur = (radix_node_t *)cur->slots[slot];
    }
    if (!cur) return NULL;
    return (page_t *)cur->slots[index & RADIX_MASK];
}

static bool radix_insert(radix_tree_t *tree, u64 index, page_t *pg) {
    if (!tree || !pg) return false;

    u8 req_height = 1;
    while (req_height < 11 && index > radix_max_for_height(req_height)) {
        req_height++;
    }

    if (!tree->root) {
        tree->root = radix_alloc_node(req_height);
        if (!tree->root) return false;
        tree->max_index = radix_max_for_height(req_height);
    } else {
        while (tree->root->height < req_height) {
            radix_node_t *new_root = radix_alloc_node((u8)(tree->root->height + 1));
            if (!new_root) return false;
            new_root->slots[0] = tree->root;
            new_root->count = 1;
            tree->root = new_root;
            tree->max_index = radix_max_for_height(new_root->height);
        }
    }

    radix_node_t *cur = tree->root;
    while (cur->height > 1) {
        u32 shift = (u32)(cur->height - 1) * RADIX_BITS;
        u32 slot = (u32)((index >> shift) & RADIX_MASK);
        radix_node_t *child = (radix_node_t *)cur->slots[slot];
        if (!child) {
            child = radix_alloc_node((u8)(cur->height - 1));
            if (!child) return false;
            cur->slots[slot] = child;
            cur->count++;
        }
        cur = child;
    }

    u32 leaf_slot = (u32)(index & RADIX_MASK);
    if (!cur->slots[leaf_slot]) cur->count++;
    cur->slots[leaf_slot] = pg;
    return true;
}

static page_t *radix_delete_rec(radix_node_t *node, u64 index, bool *empty_out) {
    if (!node) {
        *empty_out = true;
        return NULL;
    }
    if (node->height == 1) {
        u32 slot = (u32)(index & RADIX_MASK);
        page_t *old = (page_t *)node->slots[slot];
        if (old) {
            node->slots[slot] = NULL;
            if (node->count > 0) node->count--;
        }
        *empty_out = (node->count == 0);
        return old;
    }
    u32 shift = (u32)(node->height - 1) * RADIX_BITS;
    u32 slot = (u32)((index >> shift) & RADIX_MASK);
    radix_node_t *child = (radix_node_t *)node->slots[slot];
    if (!child) {
        *empty_out = false;
        return NULL;
    }
    bool child_empty = false;
    page_t *old = radix_delete_rec(child, index, &child_empty);
    if (child_empty) {
        radix_free_node(child);
        node->slots[slot] = NULL;
        if (node->count > 0) node->count--;
    }
    *empty_out = (node->count == 0);
    return old;
}

static page_t *radix_delete(radix_tree_t *tree, u64 index) {
    if (!tree || !tree->root || index > tree->max_index) return NULL;
    bool root_empty = false;
    page_t *old = radix_delete_rec(tree->root, index, &root_empty);
    if (root_empty) {
        radix_free_node(tree->root);
        tree->root = NULL;
        tree->max_index = 0;
    }
    return old;
}

static void radix_collect_node(radix_node_t *node, u64 prefix,
                               page_t **out, u32 *nout, u32 max_out,
                               bool dirty_only) {
    if (!node || *nout >= max_out) return;
    if (node->height == 1) {
        for (u32 i = 0; i < RADIX_SIZE && *nout < max_out; i++) {
            page_t *pg = (page_t *)node->slots[i];
            if (!pg) continue;
            if (dirty_only &&
                (!(pg->flags & PAGE_FLAG_DIRTY) || (pg->flags & PAGE_FLAG_WRITEBACK))) {
                continue;
            }
            out[(*nout)++] = pg;
        }
        return;
    }
    u32 shift = (u32)(node->height - 1) * RADIX_BITS;
    for (u32 i = 0; i < RADIX_SIZE && *nout < max_out; i++) {
        if (node->slots[i]) {
            radix_collect_node((radix_node_t *)node->slots[i],
                               prefix | ((u64)i << shift),
                               out, nout, max_out, dirty_only);
        }
    }
}

/* ---- Two-List Active / Inactive LRU (caller holds g_reclaim_lock) ---- */

static void lru_push_head(page_t **head, page_t **tail, page_t *pg, u8 state) {
    pg->lru_state = state;
    pg->lru_prev = NULL;
    pg->lru_next = *head;
    if (*head) (*head)->lru_prev = pg;
    else *tail = pg;
    *head = pg;
}

static void lru_unlink(page_t **head, page_t **tail, page_t *pg) {
    if (pg->lru_prev) pg->lru_prev->lru_next = pg->lru_next;
    else *head = pg->lru_next;
    if (pg->lru_next) pg->lru_next->lru_prev = pg->lru_prev;
    else *tail = pg->lru_prev;
    pg->lru_next = NULL;
    pg->lru_prev = NULL;
    pg->lru_state = PAGE_LRU_NONE;
}

static void lru_add_inactive_locked(page_t *pg) {
    if (pg->lru_state != PAGE_LRU_NONE) return;
    pg->flags |= PAGE_FLAG_LRU;
    pg->flags &= ~PAGE_FLAG_ACTIVE;
    mglru_set_gen(pg, 0);
    pg->last_access = ++g_lru_clock;
    lru_push_head(&g_inactive_head, &g_inactive_tail, pg, PAGE_LRU_INACTIVE);
    g_inactive_count++;
}

/* Multi-generational LRU aging pass: referenced pages are promoted to the
 * youngest generation (0) and have their hardware reference bit cleared;
 * unreferenced pages advance one generation (capped at gen 3). */
u64 mglru_age(void) {
    u64 aged = 0;
    u64 f = spin_lock_irqsave(&g_reclaim_lock);
    g_mglru_cycles++;
    for (int list = 0; list < 2; list++) {
        page_t *cur = (list == 0) ? g_active_tail : g_inactive_tail;
        while (cur) {
            page_t *prev = cur->lru_prev;
            if (cur->flags & PAGE_FLAG_REFERENCED) {
                cur->flags &= ~PAGE_FLAG_REFERENCED;
                mglru_set_gen(cur, 0);
            } else {
                u8 g = mglru_page_gen(cur);
                if (g < MGLRU_NR_GENS - 1) {
                    mglru_set_gen(cur, (u8)(g + 1));
                    aged++;
                }
            }
            cur = prev;
        }
    }
    spin_unlock_irqrestore(&g_reclaim_lock, f);
    __atomic_fetch_add(&g_stat_mglru_aged, aged, __ATOMIC_RELAXED);
    return aged;
}

static void lru_remove_locked(page_t *pg) {
    if (pg->lru_state == PAGE_LRU_INACTIVE) {
        lru_unlink(&g_inactive_head, &g_inactive_tail, pg);
        if (g_inactive_count > 0) g_inactive_count--;
    } else if (pg->lru_state == PAGE_LRU_ACTIVE) {
        lru_unlink(&g_active_head, &g_active_tail, pg);
        if (g_active_count > 0) g_active_count--;
    }
    pg->flags &= ~(PAGE_FLAG_LRU | PAGE_FLAG_ACTIVE);
}

void pagecache_mark_accessed(page_t *pg) {
    if (!pg) return;
    u64 f = spin_lock_irqsave(&g_reclaim_lock);
    pg->last_access = ++g_lru_clock;
    mglru_set_gen(pg, 0);
    if (pg->lru_state == PAGE_LRU_INACTIVE) {
        if (pg->flags & PAGE_FLAG_REFERENCED) {
            /* Second hit promotes Inactive -> Active */
            lru_unlink(&g_inactive_head, &g_inactive_tail, pg);
            if (g_inactive_count > 0) g_inactive_count--;
            pg->flags &= ~PAGE_FLAG_REFERENCED;
            pg->flags |= PAGE_FLAG_ACTIVE;
            lru_push_head(&g_active_head, &g_active_tail, pg, PAGE_LRU_ACTIVE);
            g_active_count++;
        } else {
            pg->flags |= PAGE_FLAG_REFERENCED;
        }
    } else if (pg->lru_state == PAGE_LRU_ACTIVE) {
        pg->flags |= PAGE_FLAG_REFERENCED;
    }
    spin_unlock_irqrestore(&g_reclaim_lock, f);
}

/* ---- address_space Registry ---- */

static address_space_t *as_find_or_create(u64 key, int mount_idx, const char *path,
                                          block_device_t *bdev,
                                          as_readpage_fn rd, as_writepage_fn wr,
                                          usize file_size) {
    u32 b = (u32)(key % AS_HASH_BUCKETS);
    u64 f = spin_lock_irqsave(&g_as_hash_lock);
    for (address_space_t *cur = g_as_buckets[b]; cur; cur = cur->hash_next) {
        if (cur->inode_key == key &&
            cur->bdev == bdev &&
            cur->mount_idx == mount_idx &&
            (!path || strcmp(cur->path, path) == 0)) {
            if (rd) cur->readpage = rd;
            if (wr) cur->writepage = wr;
            if (file_size > 0) cur->file_size = file_size;
            __atomic_fetch_add(&cur->refcount, 1, __ATOMIC_RELAXED);
            spin_unlock_irqrestore(&g_as_hash_lock, f);
            return cur;
        }
    }
    spin_unlock_irqrestore(&g_as_hash_lock, f);

    address_space_t *as = g_as_cache ?
        (address_space_t *)kmem_cache_alloc(g_as_cache) :
        (address_space_t *)kmalloc(sizeof(address_space_t));
    if (!as) return NULL;
    memset(as, 0, sizeof(*as));
    as->inode_key = key;
    as->readpage = rd;
    as->writepage = wr;
    as->bdev = bdev;
    as->mount_idx = mount_idx;
    as->file_size = file_size;
    as->refcount = 1;
    as->active = true;
    spin_init_ranked(&as->lock, LOCK_RANK_PAGECACHE, "addr_space");
    if (path) {
        strncpy(as->path, path, sizeof(as->path) - 1);
        as->path[sizeof(as->path) - 1] = '\0';
    }

    f = spin_lock_irqsave(&g_as_hash_lock);
    for (address_space_t *cur = g_as_buckets[b]; cur; cur = cur->hash_next) {
        if (cur->inode_key == key &&
            cur->bdev == bdev &&
            cur->mount_idx == mount_idx &&
            (!path || strcmp(cur->path, path) == 0)) {
            __atomic_fetch_add(&cur->refcount, 1, __ATOMIC_RELAXED);
            spin_unlock_irqrestore(&g_as_hash_lock, f);
            if (g_as_cache) kmem_cache_free(g_as_cache, as);
            else kfree(as);
            return cur;
        }
    }
    as->hash_next = g_as_buckets[b];
    g_as_buckets[b] = as;
    spin_unlock_irqrestore(&g_as_hash_lock, f);
    return as;
}

address_space_t *pagecache_get_file_as(int mount_idx, const char *path,
                                       as_readpage_fn rd, as_writepage_fn wr,
                                       usize file_size) {
    return as_find_or_create(fnv1a_file_key(mount_idx, path), mount_idx, path,
                             NULL, rd, wr, file_size);
}

address_space_t *pagecache_get_bdev_as(block_device_t *dev,
                                       as_readpage_fn rd, as_writepage_fn wr) {
    if (!dev) return NULL;
    return as_find_or_create(fnv1a_bdev_key(dev), -1, NULL, dev, rd, wr, 0);
}

address_space_t *pagecache_get_as(address_space_t *as) {
    if (!as) return NULL;
    __atomic_fetch_add(&as->refcount, 1, __ATOMIC_RELAXED);
    return as;
}

void pagecache_put_as(address_space_t *as) {
    if (!as) return;
    /* address_spaces stay registered in g_as_buckets while cached pages exist */
    (void)__atomic_sub_fetch(&as->refcount, 1, __ATOMIC_ACQ_REL);
}

/* ---- Core Page Cache Operations ---- */

page_t *pagecache_find_get_page(address_space_t *as, u64 pgoff) {
    if (!as) return NULL;
    u64 f = spin_lock_irqsave(&as->lock);
    page_t *pg = radix_lookup(&as->page_tree, pgoff);
    if (pg) {
        __atomic_add_fetch(&pg->refcount, 1, __ATOMIC_ACQ_REL);
        spin_unlock_irqrestore(&as->lock, f);
        pagecache_mark_accessed(pg);
        __atomic_fetch_add(&g_stat_hits, 1, __ATOMIC_RELAXED);
        return pg;
    }
    spin_unlock_irqrestore(&as->lock, f);
    return NULL;
}

page_t *pagecache_get_or_read(address_space_t *as, u64 pgoff, bool *hit_out) {
    if (!as) return NULL;
    if (hit_out) *hit_out = false;

    page_t *pg = pagecache_find_get_page(as, pgoff);
    if (pg) {
        if (hit_out) *hit_out = true;
        return pg;
    }

    __atomic_fetch_add(&g_stat_misses, 1, __ATOMIC_RELAXED);

    u64 phys = pmm_alloc_page();
    if (!phys) return NULL;
    pg = pmm_get_page(phys);
    if (!pg) {
        pmm_free_page(phys);
        return NULL;
    }
    memset(vmm_phys_to_virt(phys), 0, PAGE_SIZE);

    if (as->readpage) {
        if (as->readpage(as, pgoff, pg) < 0) {
            pmm_free_page(phys);
            return NULL;
        }
    }

    u64 f = spin_lock_irqsave(&as->lock);
    page_t *existing = radix_lookup(&as->page_tree, pgoff);
    if (existing) {
        __atomic_add_fetch(&existing->refcount, 1, __ATOMIC_ACQ_REL);
        spin_unlock_irqrestore(&as->lock, f);
        pmm_free_page(phys);
        pagecache_mark_accessed(existing);
        if (hit_out) *hit_out = true;
        return existing;
    }

    pg->mapping = as;
    pg->index = pgoff;
    /* refcount=2: 1 owned by page cache, 1 returned to caller */
    __atomic_store_n(&pg->refcount, 2, __ATOMIC_RELEASE);

    if (!radix_insert(&as->page_tree, pgoff, pg)) {
        pg->mapping = NULL;
        spin_unlock_irqrestore(&as->lock, f);
        __atomic_store_n(&pg->refcount, 1, __ATOMIC_RELEASE);
        pmm_free_page(phys);
        return NULL;
    }
    as->nr_pages++;

    u64 rf = spin_lock_irqsave(&g_reclaim_lock);
    lru_add_inactive_locked(pg);
    spin_unlock_irqrestore(&g_reclaim_lock, rf);

    spin_unlock_irqrestore(&as->lock, f);
    return pg;
}

void pagecache_mark_dirty(address_space_t *as, page_t *pg) {
    if (!as || !pg) return;
    u64 f = spin_lock_irqsave(&as->lock);
    if (!(pg->flags & PAGE_FLAG_DIRTY)) {
        __atomic_or_fetch(&pg->flags, PAGE_FLAG_DIRTY, __ATOMIC_ACQ_REL);
        as->nr_dirty++;
        __atomic_fetch_add(&g_stat_dirty, 1, __ATOMIC_RELAXED);
    }
    spin_unlock_irqrestore(&as->lock, f);
}

int pagecache_writeback_as(address_space_t *as) {
    if (!as || !as->writepage) return 0;

    int total_flushed = 0;
    for (;;) {
        page_t *batch[MAX_WRITEBACK_BATCH];
        u32 n = 0;

        u64 f = spin_lock_irqsave(&as->lock);
        radix_collect_node(as->page_tree.root, 0, batch, &n, MAX_WRITEBACK_BATCH, true);
        for (u32 i = 0; i < n; i++) {
            __atomic_or_fetch(&batch[i]->flags, PAGE_FLAG_WRITEBACK, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&batch[i]->refcount, 1, __ATOMIC_ACQ_REL);
        }
        spin_unlock_irqrestore(&as->lock, f);

        if (n == 0) break;

        for (u32 i = 0; i < n; i++) {
            page_t *pg = batch[i];
            int wr = as->writepage(as, pg->index, pg);

            u64 af = spin_lock_irqsave(&as->lock);
            __atomic_and_fetch(&pg->flags, ~PAGE_FLAG_WRITEBACK, __ATOMIC_ACQ_REL);
            if (wr == 0 && (pg->flags & PAGE_FLAG_DIRTY)) {
                __atomic_and_fetch(&pg->flags, ~PAGE_FLAG_DIRTY, __ATOMIC_ACQ_REL);
                if (as->nr_dirty > 0) as->nr_dirty--;
                if (__atomic_load_n(&g_stat_dirty, __ATOMIC_RELAXED) > 0) {
                    __atomic_fetch_sub(&g_stat_dirty, 1, __ATOMIC_RELAXED);
                }
                __atomic_fetch_add(&g_stat_writebacks, 1, __ATOMIC_RELAXED);
                total_flushed++;
            }
            spin_unlock_irqrestore(&as->lock, af);
            pmm_page_unref(page_to_phys(pg));
        }

        if (n < MAX_WRITEBACK_BATCH) break;
    }
    return total_flushed;
}

int pagecache_writeback_all(void) {
    int total = 0;
    for (u32 b = 0; b < AS_HASH_BUCKETS; b++) {
        address_space_t *snapshot[16];
        u32 ns = 0;
        u64 hf = spin_lock_irqsave(&g_as_hash_lock);
        for (address_space_t *cur = g_as_buckets[b]; cur && ns < 16; cur = cur->hash_next) {
            if (cur->nr_dirty > 0 && cur->writepage) {
                __atomic_fetch_add(&cur->refcount, 1, __ATOMIC_RELAXED);
                snapshot[ns++] = cur;
            }
        }
        spin_unlock_irqrestore(&g_as_hash_lock, hf);

        for (u32 i = 0; i < ns; i++) {
            int n = pagecache_writeback_as(snapshot[i]);
            if (n > 0) total += n;
            pagecache_put_as(snapshot[i]);
        }
    }
    return total;
}

void pagecache_invalidate_as(address_space_t *as) {
    if (!as) return;
    for (;;) {
        page_t *batch[MAX_SHRINK_BATCH];
        u32 n = 0;
        u64 f = spin_lock_irqsave(&as->lock);
        radix_collect_node(as->page_tree.root, 0, batch, &n, MAX_SHRINK_BATCH, false);
        for (u32 i = 0; i < n; i++) {
            page_t *pg = batch[i];
            (void)radix_delete(&as->page_tree, pg->index);
            if (as->nr_pages > 0) as->nr_pages--;
            if (pg->flags & PAGE_FLAG_DIRTY) {
                if (as->nr_dirty > 0) as->nr_dirty--;
                if (__atomic_load_n(&g_stat_dirty, __ATOMIC_RELAXED) > 0) {
                    __atomic_fetch_sub(&g_stat_dirty, 1, __ATOMIC_RELAXED);
                }
            }
            pg->mapping = NULL;
            u64 rf = spin_lock_irqsave(&g_reclaim_lock);
            lru_remove_locked(pg);
            spin_unlock_irqrestore(&g_reclaim_lock, rf);
        }
        spin_unlock_irqrestore(&as->lock, f);

        if (n == 0) break;
        for (u32 i = 0; i < n; i++) {
            pmm_page_unref(page_to_phys(batch[i]));
        }
    }
}

void pagecache_invalidate_file(int mount_idx, const char *path) {
    if (!path) return;
    u64 key = fnv1a_file_key(mount_idx, path);
    u32 b = (u32)(key % AS_HASH_BUCKETS);
    address_space_t *found = NULL;

    u64 hf = spin_lock_irqsave(&g_as_hash_lock);
    for (address_space_t *cur = g_as_buckets[b]; cur; cur = cur->hash_next) {
        if (cur->inode_key == key && cur->mount_idx == mount_idx &&
            strcmp(cur->path, path) == 0) {
            __atomic_fetch_add(&cur->refcount, 1, __ATOMIC_RELAXED);
            found = cur;
            break;
        }
    }
    spin_unlock_irqrestore(&g_as_hash_lock, hf);

    if (found) {
        pagecache_invalidate_as(found);
        pagecache_put_as(found);
    }
}

/* ---- Clean File-Page Reclaim (Two-List Clock-Pro / Second-Chance) ---- */

u64 reclaim_shrink(u64 target_pages) {
    if (target_pages == 0) return 0;
    u64 reclaimed = 0;
    u32 empty_passes = 0;
    (void)mglru_age();

    while (reclaimed < target_pages) {
        page_t *cands[MAX_SHRINK_BATCH];
        address_space_t *cand_as[MAX_SHRINK_BATCH];
        u32 nc = 0;
        u64 rotated = 0;

        u64 rf = spin_lock_irqsave(&g_reclaim_lock);

        /* Step 1: Demote unreferenced Active pages to Inactive head (or clear Referenced) */
        u64 active_target = g_active_count;
        for (u64 i = 0; i < active_target && g_active_tail; i++) {
            page_t *pg = g_active_tail;
            if (pg->flags & PAGE_FLAG_REFERENCED) {
                pg->flags &= ~PAGE_FLAG_REFERENCED;
                lru_unlink(&g_active_head, &g_active_tail, pg);
                lru_push_head(&g_active_head, &g_active_tail, pg, PAGE_LRU_ACTIVE);
                pg->flags |= PAGE_FLAG_LRU | PAGE_FLAG_ACTIVE;
                rotated++;
            } else {
                lru_unlink(&g_active_head, &g_active_tail, pg);
                if (g_active_count > 0) g_active_count--;
                pg->flags &= ~PAGE_FLAG_ACTIVE;
                u8 g = mglru_page_gen(pg);
                if (g < MGLRU_NR_GENS - 1) mglru_set_gen(pg, (u8)(g + 1));
                lru_push_head(&g_inactive_head, &g_inactive_tail, pg, PAGE_LRU_INACTIVE);
                pg->flags |= PAGE_FLAG_LRU;
                g_inactive_count++;
                rotated++;
            }
        }

        /* Step 2: Scan Inactive tail for clean, unpinned, cache-only pages.
         * Pass 0 prefers pages that have aged past the youngest generation;
         * pass 1 falls back to gen-0 pages only if no older candidates exist. */
        for (int sel_pass = 0; sel_pass < 2; sel_pass++) {
            bool allow_young = (sel_pass == 1);
            u64 inact_scan = g_inactive_count;
            u64 scanned = 0;
            page_t *cur = g_inactive_tail;
            while (cur && scanned < inact_scan && nc < MAX_SHRINK_BATCH &&
                   (reclaimed + nc) < target_pages) {
                page_t *prev = cur->lru_prev;
                scanned++;

                if (cur->flags & PAGE_FLAG_REFERENCED) {
                    /* Give second chance: promote to Active */
                    cur->flags &= ~PAGE_FLAG_REFERENCED;
                    mglru_set_gen(cur, 0);
                    lru_unlink(&g_inactive_head, &g_inactive_tail, cur);
                    if (g_inactive_count > 0) g_inactive_count--;
                    lru_push_head(&g_active_head, &g_active_tail, cur, PAGE_LRU_ACTIVE);
                    cur->flags |= PAGE_FLAG_LRU | PAGE_FLAG_ACTIVE;
                    g_active_count++;
                    rotated++;
                    cur = prev;
                    continue;
                }

                if (!allow_young && mglru_page_gen(cur) == 0) {
                    cur = prev;
                    continue;
                }

                if ((cur->flags & (PAGE_FLAG_DIRTY | PAGE_FLAG_LOCKED | PAGE_FLAG_WRITEBACK)) ||
                    __atomic_load_n(&cur->refcount, __ATOMIC_ACQUIRE) != 1 ||
                    cur->mapping == NULL) {
                    cur = prev;
                    continue;
                }

                lru_unlink(&g_inactive_head, &g_inactive_tail, cur);
                if (g_inactive_count > 0) g_inactive_count--;
                cur->flags &= ~(PAGE_FLAG_LRU | PAGE_FLAG_ACTIVE);
                __atomic_or_fetch(&cur->flags, PAGE_FLAG_LOCKED, __ATOMIC_ACQ_REL);
                cands[nc] = cur;
                cand_as[nc] = pagecache_get_as(cur->mapping);
                nc++;
                cur = prev;
            }
            if (nc > 0) break;
        }
        spin_unlock_irqrestore(&g_reclaim_lock, rf);

        if (nc == 0) {
            if (rotated == 0 || ++empty_passes >= 3) break;
            continue;
        }
        empty_passes = 0;

        /* Step 3: Remove from address_space under as->lock (25) and free to PMM */
        for (u32 i = 0; i < nc; i++) {
            page_t *pg = cands[i];
            address_space_t *as = cand_as[i];
            bool freed = false;

            if (as) {
                u64 af = spin_lock_irqsave(&as->lock);
                if (pg->mapping == as &&
                    __atomic_load_n(&pg->refcount, __ATOMIC_ACQUIRE) == 1 &&
                    !(pg->flags & PAGE_FLAG_DIRTY)) {
                    (void)radix_delete(&as->page_tree, pg->index);
                    if (as->nr_pages > 0) as->nr_pages--;
                    pg->mapping = NULL;
                    freed = true;
                }
                spin_unlock_irqrestore(&as->lock, af);
            }

            if (freed) {
                __atomic_and_fetch(&pg->flags, ~PAGE_FLAG_LOCKED, __ATOMIC_ACQ_REL);
                pmm_page_unref(page_to_phys(pg));
                __atomic_fetch_add(&g_stat_evictions, 1, __ATOMIC_RELAXED);
                __atomic_fetch_add(&g_stat_mglru_evictions, 1, __ATOMIC_RELAXED);
                reclaimed++;
            } else {
                u64 r2 = spin_lock_irqsave(&g_reclaim_lock);
                __atomic_and_fetch(&pg->flags, ~PAGE_FLAG_LOCKED, __ATOMIC_ACQ_REL);
                if (pg->mapping) lru_add_inactive_locked(pg);
                spin_unlock_irqrestore(&g_reclaim_lock, r2);
            }
            if (as) pagecache_put_as(as);
        }
    }
    return reclaimed;
}

static u64 pmm_reclaim_hook(u64 target_pages) {
    /* Phase 8 t1: swap anonymous pages to zram0 first, then MADV_FREE, then
     * clean page-cache eviction. PSI pressure notifications stay wired. */
    u64 sw = vmm_reclaim_swap(target_pages);
    if (sw >= target_pages) {
        oom_notify_pressure(YAM_PRESSURE_LOW, NULL);
        return sw;
    }
    u64 madv = vmm_reclaim_madv_free(target_pages - sw);
    if (sw + madv >= target_pages) {
        oom_notify_pressure(YAM_PRESSURE_LOW, NULL);
        return sw + madv;
    }
    u64 ev = reclaim_shrink(target_pages - sw - madv);
    oom_notify_pressure(pmm_is_low_memory() ? YAM_PRESSURE_CRITICAL : YAM_PRESSURE_LOW, NULL);
    return sw + madv + ev;
}

/* ---- Background Writeback & Pressure Reclaim Daemon ---- */

static void pagecache_writeback_task(void *arg) {
    (void)arg;
    u32 tick = 0;
    for (;;) {
        task_sleep_ms(200);
        if (__atomic_load_n(&g_stat_dirty, __ATOMIC_RELAXED) > 0) {
            (void)pagecache_writeback_all();
        }
        if ((++tick % 5u) == 0) (void)mglru_age();
        if (pmm_is_low_memory()) {
            oom_notify_pressure(YAM_PRESSURE_CRITICAL, NULL);
            (void)vmm_reclaim_swap(128);
            (void)vmm_reclaim_madv_free(128);
            (void)reclaim_shrink(128);
        }
    }
}

void pagecache_init(void) {
    memset(g_as_buckets, 0, sizeof(g_as_buckets));
    g_radix_node_cache = kmem_cache_create("radix_node", sizeof(radix_node_t), 16);
    g_as_cache = kmem_cache_create("address_space", sizeof(address_space_t), 16);
    pmm_register_reclaim_cb(pmm_reclaim_hook);
    kprintf_color(0xFF00FF88, "[PAGECACHE] Radix XArray + Active/Inactive LRU ready\n");
}

void pagecache_start_daemon(void) {
    if (g_daemon_started) return;
    g_daemon_started = true;
    sched_spawn("kwritebackd", pagecache_writeback_task, NULL, 1);
    kprintf_color(0xFF00FF88, "[PAGECACHE] Async writeback/reclaim daemon started\n");
}

void pagecache_get_stats(pagecache_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    u64 f = spin_lock_irqsave(&g_reclaim_lock);
    out->active_pages = g_active_count;
    out->inactive_pages = g_inactive_count;
    out->cached_pages = g_active_count + g_inactive_count;
    for (page_t *pg = g_active_head; pg; pg = pg->lru_next) {
        u8 g = mglru_page_gen(pg);
        if (g < MGLRU_NR_GENS) out->mglru_gen_pages[g]++;
    }
    for (page_t *pg = g_inactive_head; pg; pg = pg->lru_next) {
        u8 g = mglru_page_gen(pg);
        if (g < MGLRU_NR_GENS) out->mglru_gen_pages[g]++;
    }
    spin_unlock_irqrestore(&g_reclaim_lock, f);
    out->dirty_pages = __atomic_load_n(&g_stat_dirty, __ATOMIC_RELAXED);
    out->hits        = __atomic_load_n(&g_stat_hits, __ATOMIC_RELAXED);
    out->misses      = __atomic_load_n(&g_stat_misses, __ATOMIC_RELAXED);
    out->evictions   = __atomic_load_n(&g_stat_evictions, __ATOMIC_RELAXED);
    out->writebacks  = __atomic_load_n(&g_stat_writebacks, __ATOMIC_RELAXED);
    out->mglru_aged  = __atomic_load_n(&g_stat_mglru_aged, __ATOMIC_RELAXED);
    out->mglru_evictions = __atomic_load_n(&g_stat_mglru_evictions, __ATOMIC_RELAXED);
    u64 total_lookups = out->hits + out->misses;
    out->hit_rate_permille = total_lookups ? (out->hits * 1000ULL) / total_lookups : 0;
    /* Fragmentation: number of live address_space objects per cached page,
     * scaled to a percentage (clamped at 100). Many small caches = higher. */
    u32 as_count = 0;
    u64 af = spin_lock_irqsave(&g_as_hash_lock);
    for (u32 b = 0; b < AS_HASH_BUCKETS; b++) {
        for (address_space_t *as = g_as_buckets[b]; as; as = as->hash_next) {
            if (as->active) as_count++;
        }
    }
    spin_unlock_irqrestore(&g_as_hash_lock, af);
    u64 frag = out->cached_pages ? ((u64)as_count * 100ULL) / out->cached_pages : 0;
    out->fragmentation_pct = frag > 100ULL ? 100ULL : frag;
}

/* ---- Self-Test: Radix Page Cache + Dirty Writeback + Clean Eviction ---- */

static u8 g_test_backing[64 * PAGE_SIZE];
static u32 g_test_backing_reads = 0;
static u32 g_test_backing_writes = 0;

static int test_as_readpage(address_space_t *as, u64 pgoff, page_t *pg) {
    (void)as;
    if (pgoff >= 64) return -1;
    memcpy(vmm_phys_to_virt(page_to_phys(pg)), g_test_backing + pgoff * PAGE_SIZE, PAGE_SIZE);
    g_test_backing_reads++;
    return 0;
}

static int test_as_writepage(address_space_t *as, u64 pgoff, page_t *pg) {
    (void)as;
    if (pgoff >= 64) return -1;
    memcpy(g_test_backing + pgoff * PAGE_SIZE, vmm_phys_to_virt(page_to_phys(pg)), PAGE_SIZE);
    g_test_backing_writes++;
    return 0;
}

void reclaim_self_test(void) {
    kprintf_color(0xFFFFDD00, "\n[PAGECACHE] === Radix Page Cache & Clean Reclaim Self-Test ===\n");
    for (u64 i = 0; i < 64; i++) {
        memset(g_test_backing + i * PAGE_SIZE, (u8)(0x30 + (i & 0x3F)), PAGE_SIZE);
    }
    g_test_backing_reads = 0;
    g_test_backing_writes = 0;

    address_space_t *as = pagecache_get_file_as(99, "/__test_radix_pc",
                                                test_as_readpage, test_as_writepage,
                                                64 * PAGE_SIZE);
    bool ok = (as != NULL);
    pagecache_stats_t s0;
    pagecache_get_stats(&s0);

    /* 1. Populate 32 pages (32 misses), then read them 32 times each (1024 hits -> >96% hit rate) */
    for (u64 p = 0; p < 32 && ok; p++) {
        bool hit = false;
        page_t *pg = pagecache_get_or_read(as, p, &hit);
        if (!pg || hit) ok = false;
        if (pg) {
            u8 *d = (u8 *)vmm_phys_to_virt(page_to_phys(pg));
            if (d[0] != (u8)(0x30 + (p & 0x3F))) ok = false;
            pmm_page_unref(page_to_phys(pg));
        }
    }
    for (u32 round = 0; round < 32 && ok; round++) {
        for (u64 p = 0; p < 32 && ok; p++) {
            bool hit = false;
            page_t *pg = pagecache_get_or_read(as, p, &hit);
            if (!pg || !hit) ok = false;
            if (pg) pmm_page_unref(page_to_phys(pg));
        }
    }
    if (g_test_backing_reads != 32) ok = false;

    /* 2. Dirty 4 pages, run writeback, verify backing store updated */
    for (u64 p = 0; p < 4 && ok; p++) {
        bool hit = false;
        page_t *pg = pagecache_get_or_read(as, p, &hit);
        if (!pg) { ok = false; break; }
        u8 *d = (u8 *)vmm_phys_to_virt(page_to_phys(pg));
        d[0] = (u8)(0xA0 + p);
        pagecache_mark_dirty(as, pg);
        pmm_page_unref(page_to_phys(pg));
    }
    int wb = pagecache_writeback_as(as);
    if (wb != 4 || g_test_backing_writes != 4 || g_test_backing[0] != 0xA0) ok = false;

    /* 3. Trigger clean page reclaim (evict all 32 clean pages).
     * Run two MGLRU aging passes first: the first clears the reference
     * bits set by the reads above, the second advances those now-cold
     * pages past generation 0 so reclaim can prefer them. */
    (void)mglru_age();
    (void)mglru_age();
    u64 ev = reclaim_shrink(64);
    if (ev < 32) ok = false;

    /* 4. Re-read page 0 to confirm intact writeback data survives eviction */
    if (ok) {
        bool hit = false;
        page_t *pg = pagecache_get_or_read(as, 0, &hit);
        if (!pg || hit) ok = false;
        if (pg) {
            u8 *d = (u8 *)vmm_phys_to_virt(page_to_phys(pg));
            if (d[0] != 0xA0) ok = false;
            pmm_page_unref(page_to_phys(pg));
        }
    }

    pagecache_invalidate_as(as);
    pagecache_put_as(as);

    pagecache_stats_t s1;
    pagecache_get_stats(&s1);
    u64 dh = s1.hits - s0.hits;
    u64 dm = s1.misses - s0.misses;
    u64 hit_pct = (dh + dm) > 0 ? (dh * 100ULL) / (dh + dm) : 0;
    bool mglru_ok = (s1.mglru_aged > s0.mglru_aged) &&
                    (s1.mglru_gen_pages[0] + s1.mglru_gen_pages[1] +
                     s1.mglru_gen_pages[2] + s1.mglru_gen_pages[3] <= s1.cached_pages);
    ok = ok && mglru_ok;

    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[PAGECACHE] Radix hit_rate=%lu%% (%lu/%lu) writebacks=%d evicted=%lu: %s\n",
                  hit_pct, dh, dh + dm, wb, ev, ok ? "PASS" : "[ FAIL ]");
    kprintf_color(ok ? 0xFF00FF88 : 0xFFFF3333,
                  "[MGLRU] generations=%d aged=%lu evictions=%lu hit_rate=%lu‰ frag=%lu%%: %s\n",
                  MGLRU_NR_GENS, (unsigned long)s1.mglru_aged,
                  (unsigned long)s1.mglru_evictions,
                  (unsigned long)s1.hit_rate_permille, (unsigned long)s1.fragmentation_pct,
                  mglru_ok ? "PASS" : "[ FAIL ]");
}
