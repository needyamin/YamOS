/* ============================================================================
 * YamKernel — Kernel Heap v0.3.0
 * Size-class buckets for small allocs, free-list for large, auto-expand
 * ============================================================================ */

#include "heap.h"
#include "pmm.h"
#include "vmm.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"

typedef struct heap_block {
    usize             size;
    bool              free;
    struct heap_block *next;
    struct heap_block *prev;
    u32               magic;
    u32               _pad[3];
} heap_block_t;

#define HEAP_MAGIC  0xDEADBEEF
#define HEAP_ALIGN  16
#define HEAP_INITIAL_PAGES 16384   /* 64MB initial heap */
#define HEAP_EXPAND_PAGES  4096    /* 16MB per expansion */

/* Size-class buckets for O(1) small allocation */
#define BUCKET_COUNT    10
#define BUCKET_MAX_SIZE 4096
static const usize bucket_sizes[BUCKET_COUNT] = {
    8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096
};

/* Every bucket object carries a 16-byte header; the payload starts right
 * after it and stays 16-byte aligned (fxsave64/xsave on task FPU state
 * faults with #GP otherwise).
 *
 *   - free:   the header's first 8 bytes hold the freelist link;
 *   - in use: they hold {magic, bucket index}.
 *
 * The previous design had no header at all: kfree() could not tell a bucket
 * object from a heap block, so it "leaked, but safe" — every small allocation
 * was lost forever, and worse, the probe at payload-sizeof(heap_block_t) read
 * *payload data*; when that data happened to contain HEAP_MAGIC (0xDEADBEEF
 * is a very common constant), kfree spliced garbage into the heap free list. */
typedef struct bucket_hdr {
    union {
        struct {
            u32 magic;
            u32 bucket;
        };
        u64 next;               /* freelist link while free */
    };
    u32 _pad[2];
} bucket_hdr_t;                 /* 16 bytes */

#define BUCKET_TAG_MAGIC 0xB00BFADEu

/* kmemalign returns an interior pointer; a 16-byte redirect tag parked right
 * before it leads kfree()/ksize() back to the real allocation. */
typedef struct aligned_tag {
    u32 magic;
    u32 _pad;
    u64 base;
} aligned_tag_t;

#define ALIGNED_TAG_MAGIC 0xA11CEDE1u

static bucket_hdr_t *buckets[BUCKET_COUNT];
static spinlock_t bucket_locks[BUCKET_COUNT];

static heap_block_t *heap_head = NULL;
static u64 heap_base = 0;
static u64 heap_end = 0;
static u64 heap_size = 0;

/* Physical ranges the heap owns. The VMM audits page-table allocations
 * against these: a page table inside the heap is silently overwritten by
 * heap traffic and takes down whatever mapping it backed (observed as an
 * apic_eoi() page fault on the LAPIC window). */
#define HEAP_MAX_REGIONS 48
static u64 heap_region_phys[HEAP_MAX_REGIONS][2];
static u32 heap_region_count = 0;

static void heap_region_add(u64 phys, usize size) {
    if (heap_region_count < HEAP_MAX_REGIONS) {
        heap_region_phys[heap_region_count][0] = phys;
        heap_region_phys[heap_region_count][1] = phys + size;
        heap_region_count++;
    }
}

u64 heap_phys_base(void) { return heap_region_count ? heap_region_phys[0][0] : 0; }
u64 heap_phys_end(void) {
    u64 e = 0;
    for (u32 i = 0; i < heap_region_count; i++)
        if (heap_region_phys[i][1] > e) e = heap_region_phys[i][1];
    return e;
}
bool heap_phys_contains(u64 phys) {
    for (u32 i = 0; i < heap_region_count; i++)
        if (phys >= heap_region_phys[i][0] && phys < heap_region_phys[i][1]) return true;
    return false;
}
static spinlock_t heap_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_HEAP, "heap");

/* Statistics */
static u64 stat_alloc_count = 0;
static u64 stat_free_count = 0;
static u64 stat_expansions = 0;

static inline usize align_up(usize val, usize align) {
    return (val + align - 1) & ~(align - 1);
}

static int bucket_index(usize size) {
    for (int i = 0; i < BUCKET_COUNT; i++) {
        if (size <= bucket_sizes[i]) return i;
    }
    return -1;
}

/* Allocate raw memory from the main heap free-list (bypasses buckets) */
static void *heap_alloc_raw(usize size) {
    size = (size + 15) & ~(usize)15;
    heap_block_t *block = heap_head;
    while (block) {
        if (block->magic != HEAP_MAGIC) return NULL;
        if (block->free && block->size >= size) {
            if (block->size > size + sizeof(heap_block_t) + HEAP_ALIGN) {
                heap_block_t *nb = (heap_block_t *)((u8 *)block + sizeof(heap_block_t) + size);
                nb->size  = block->size - size - sizeof(heap_block_t);
                nb->free  = true;
                nb->next  = block->next;
                nb->prev  = block;
                nb->magic = HEAP_MAGIC;
                if (block->next) block->next->prev = nb;
                block->next = nb;
                block->size = size;
            }
            block->free = false;
            void *ret = (void *)((u8 *)block + sizeof(heap_block_t));
            memset(ret, 0, size);
            return ret;
        }
        block = block->next;
    }
    return NULL;
}

/* Populate a bucket by carving a heap page into fixed-size tagged objects.
 * The freelist link lives in the header; the payload starts after the 16-byte
 * header. Stride is rounded to 16 so every payload stays 16-byte aligned. */
static void bucket_refill(int idx) {
    usize obj_size = bucket_sizes[idx];
    usize stride = align_up(obj_size + sizeof(bucket_hdr_t), 16);
    if (stride < sizeof(bucket_hdr_t) + sizeof(bucket_hdr_t))
        stride = 2 * sizeof(bucket_hdr_t);

    /* Allocate directly from main heap to avoid recursive kmalloc -> bucket_refill */
    usize page_alloc = PAGE_SIZE;
    u64 hf = spin_lock_irqsave(&heap_lock);
    void *block = heap_alloc_raw(page_alloc);
    spin_unlock_irqrestore(&heap_lock, hf);
    if (!block) return;

    usize count = page_alloc / stride;
    u8 *usable = (u8 *)block;
    for (usize i = 0; i < count; i++) {
        bucket_hdr_t *obj = (bucket_hdr_t *)(usable + i * stride);
        obj->next = (u64)(uintptr_t)buckets[idx];   /* free: link in header */
        buckets[idx] = obj;
    }
}

static bool heap_expand(void) {
    /* Diagnostic: free-list state at the moment of expansion. */
    {
        usize total_free = 0, largest = 0, nblocks = 0, used = 0;
        for (heap_block_t *b = heap_head; b; b = b->next) {
            nblocks++;
            if (b->free) { total_free += b->size; if (b->size > largest) largest = b->size; }
            else used += b->size;
        }
        kprintf_color(0xFFFFAA44,
                      "[HEAP] expand: blocks=%lu used=%luKB free=%luKB largest-free=%luB\n",
                      (unsigned long)nblocks, (unsigned long)(used / 1024),
                      (unsigned long)(total_free / 1024), (unsigned long)largest);
    }
    kprintf_color(0xFFAA44FF, "[HEAP] expand: requesting %lu pages\n",
                  (unsigned long)HEAP_EXPAND_PAGES);
    u64 phys = pmm_alloc_pages(HEAP_EXPAND_PAGES);
    if (!phys) return false;
    kprintf_color(0xFFFFAA44, "[HEAP] expand region phys 0x%lx..0x%lx\n",
                  (unsigned long)phys,
                  (unsigned long)(phys + (u64)HEAP_EXPAND_PAGES * PAGE_SIZE));

    u64 new_base = (u64)vmm_phys_to_virt(phys);
    usize new_size = HEAP_EXPAND_PAGES * PAGE_SIZE;
    heap_region_add(phys, new_size);

    /* Create a free block in the new region */
    heap_block_t *new_block = (heap_block_t *)new_base;
    new_block->size  = new_size - sizeof(heap_block_t);
    new_block->free  = true;
    new_block->magic = HEAP_MAGIC;
    new_block->prev  = NULL;
    new_block->next  = NULL;

    /* Append to the end of the heap list */
    heap_block_t *last = heap_head;
    if (last) {
        while (last->next) last = last->next;
        last->next = new_block;
        new_block->prev = last;
    } else {
        heap_head = new_block;
    }

    heap_size += new_size;
    heap_end = new_base + new_size;
    stat_expansions++;

    kprintf_color(0xFF00FF88, "[HEAP] Expanded by %lu KB (total %lu KB)\n",
                  new_size / 1024, heap_size / 1024);
    return true;
}

void heap_init(void) {
    u64 phys = pmm_alloc_pages(HEAP_INITIAL_PAGES);
    if (!phys) {
        kprintf_color(0xFFFF3333, "[HEAP] FATAL: Cannot allocate initial heap!\n");
        return;
    }

    heap_base = (u64)vmm_phys_to_virt(phys);
    heap_size = HEAP_INITIAL_PAGES * PAGE_SIZE;
    heap_end  = heap_base + heap_size;
    heap_region_add(phys, heap_size);

    heap_head = (heap_block_t *)heap_base;
    heap_head->size  = heap_size - sizeof(heap_block_t);
    heap_head->free  = true;
    heap_head->next  = NULL;
    heap_head->prev  = NULL;
    heap_head->magic = HEAP_MAGIC;

    /* Initialize bucket locks */
    for (int i = 0; i < BUCKET_COUNT; i++) {
        buckets[i] = NULL;
        spin_init_ranked(&bucket_locks[i], LOCK_RANK_HEAP_BUCKET, "heap_bucket");
    }

    kprintf_color(0xFF00FF88, "[HEAP] Initialized: %lu KB at 0x%lx (bucket alloc enabled)\n",
                  heap_size / 1024, heap_base);
}

void *kmalloc(usize size) {
    if (size == 0) return NULL;

    /* Try bucket allocator for small sizes */
    int bidx = bucket_index(size);
    if (bidx >= 0) {
        u64 f = spin_lock_irqsave(&bucket_locks[bidx]);
        if (!buckets[bidx]) bucket_refill(bidx);
        bucket_hdr_t *obj = buckets[bidx];
        if (obj) {
            buckets[bidx] = (bucket_hdr_t *)(uintptr_t)obj->next;
            obj->magic  = BUCKET_TAG_MAGIC;
            obj->bucket = (u32)bidx;
            spin_unlock_irqrestore(&bucket_locks[bidx], f);
            stat_alloc_count++;
            return (void *)(obj + 1);
        }
        spin_unlock_irqrestore(&bucket_locks[bidx], f);
        /* Fall through to main allocator if bucket refill failed */
    }

    size = align_up(size, HEAP_ALIGN);

    u64 f = spin_lock_irqsave(&heap_lock);

retry:;
    heap_block_t *block = heap_head;
    while (block) {
        if (block->magic != HEAP_MAGIC) {
            kprintf_color(0xFFFF3333, "[HEAP] Corruption detected!\n");
            spin_unlock_irqrestore(&heap_lock, f);
            return NULL;
        }
        if (block->free && block->size >= size) {
            if (block->size > size + sizeof(heap_block_t) + HEAP_ALIGN) {
                heap_block_t *new_block = (heap_block_t *)((u8 *)block + sizeof(heap_block_t) + size);
                new_block->size  = block->size - size - sizeof(heap_block_t);
                new_block->free  = true;
                new_block->next  = block->next;
                new_block->prev  = block;
                new_block->magic = HEAP_MAGIC;
                if (block->next) block->next->prev = new_block;
                block->next = new_block;
                block->size = size;
            }
            block->free = false;
            stat_alloc_count++;
            spin_unlock_irqrestore(&heap_lock, f);
            return (void *)((u8 *)block + sizeof(heap_block_t));
        }
        block = block->next;
    }

    /* Try expanding the heap */
    kprintf_color(0xFFFFAA44, "[HEAP] no free block for %lu bytes; expanding\n",
                  (unsigned long)size);
    if (heap_expand()) goto retry;

    spin_unlock_irqrestore(&heap_lock, f);
    kprintf_color(0xFFFF3333, "[HEAP] Out of memory (requested %lu bytes)\n", size);
    return NULL;
}

void *kcalloc(usize count, usize size) {
    usize total = count * size;
    void *ptr = kmalloc(total);
    if (ptr) memset(ptr, 0, total);
    return ptr;
}

/* Returns the bucket header for an allocation, or NULL if `ptr` is not a
 * tagged bucket object. */
static bucket_hdr_t *bucket_hdr_of(void *ptr) {
    bucket_hdr_t *hdr = (bucket_hdr_t *)((u8 *)ptr - sizeof(bucket_hdr_t));
    if (hdr->magic != BUCKET_TAG_MAGIC) return NULL;
    if (hdr->bucket >= BUCKET_COUNT) return NULL;
    return hdr;
}

void kfree(void *ptr) {
    if (!ptr) return;

    /* kmemalign interior pointer: follow the redirect to the real allocation. */
    aligned_tag_t *at = (aligned_tag_t *)((u8 *)ptr - sizeof(aligned_tag_t));
    if (at->magic == ALIGNED_TAG_MAGIC) {
        kfree((void *)(uintptr_t)at->base);
        return;
    }

    /* Tagged bucket object: return it to its size class. */
    bucket_hdr_t *hdr = bucket_hdr_of(ptr);
    if (hdr) {
        u32 bidx = hdr->bucket;
        u64 f = spin_lock_irqsave(&bucket_locks[bidx]);
        hdr->next = (u64)(uintptr_t)buckets[bidx];
        buckets[bidx] = hdr;
        spin_unlock_irqrestore(&bucket_locks[bidx], f);
        stat_free_count++;
        return;
    }

    u64 f = spin_lock_irqsave(&heap_lock);
    heap_block_t *block = (heap_block_t *)((u8 *)ptr - sizeof(heap_block_t));

    if (block->magic != HEAP_MAGIC) {
        /* Neither a bucket object nor a heap block: freeing something that
         * was never allocated (or already freed / overwritten). Leak it
         * rather than corrupt the free list — but count and report it, a
         * flood here means heap corruption upstream. */
        static u32 kfree_bad = 0;
        kfree_bad++;
        if (kfree_bad <= 8)
            kprintf_color(0xFFFF5555,
                          "[HEAP] kfree: unrecognised block at %p (#%lu leaked)\n",
                          ptr, (unsigned long)kfree_bad);
        spin_unlock_irqrestore(&heap_lock, f);
        return;
    }
    if (block->free) {
        spin_unlock_irqrestore(&heap_lock, f);
        return;
    }

    block->free = true;
    stat_free_count++;

    if (block->next && block->next->free) {
        block->size += sizeof(heap_block_t) + block->next->size;
        block->next = block->next->next;
        if (block->next) block->next->prev = block;
    }
    if (block->prev && block->prev->free) {
        block->prev->size += sizeof(heap_block_t) + block->size;
        block->prev->next = block->next;
        if (block->next) block->next->prev = block->prev;
    }
    spin_unlock_irqrestore(&heap_lock, f);
}

void *krealloc(void *ptr, usize new_size) {
    if (!ptr) return kmalloc(new_size);
    if (new_size == 0) { kfree(ptr); return NULL; }

    usize old_cap = ksize(ptr);
    if (old_cap >= new_size) return ptr;
    void *new_ptr = kmalloc(new_size);
    if (new_ptr) {
        memcpy(new_ptr, ptr, old_cap < new_size ? old_cap : new_size);
        kfree(ptr);
    }
    return new_ptr;
}

void *kmemalign(usize alignment, usize size) {
    if (alignment < HEAP_ALIGN) alignment = HEAP_ALIGN;
    u8 *raw = kmalloc(size + alignment + sizeof(aligned_tag_t));
    if (!raw) return NULL;
    u8 *aligned = (u8 *)(((u64)raw + sizeof(aligned_tag_t) + alignment - 1) &
                         ~(u64)(alignment - 1));
    aligned_tag_t *tag = (aligned_tag_t *)(aligned - sizeof(aligned_tag_t));
    tag->magic = ALIGNED_TAG_MAGIC;
    tag->_pad  = 0;
    tag->base  = (u64)(uintptr_t)raw;
    return aligned;
}

usize ksize(void *ptr) {
    if (!ptr) return 0;
    aligned_tag_t *at = (aligned_tag_t *)((u8 *)ptr - sizeof(aligned_tag_t));
    if (at->magic == ALIGNED_TAG_MAGIC) return ksize((void *)(uintptr_t)at->base);
    bucket_hdr_t *hdr = bucket_hdr_of(ptr);
    if (hdr) return bucket_sizes[hdr->bucket];
    heap_block_t *block = (heap_block_t *)((u8 *)ptr - sizeof(heap_block_t));
    if (block->magic != HEAP_MAGIC) return 0;
    return block->size;
}

void heap_get_stats(heap_stats_t *out) {
    if (!out) return;
    out->total_bytes = heap_size;
    out->alloc_count = stat_alloc_count;
    out->free_count = stat_free_count;
    out->expansions = stat_expansions;
    out->used_bytes = 0;
    out->free_bytes = 0;
    for (heap_block_t *b = heap_head; b; b = b->next) {
        if (b->free) out->free_bytes += b->size;
        else out->used_bytes += b->size;
    }
}

void heap_print_stats(void) {
    heap_stats_t s;
    heap_get_stats(&s);
    kprintf_color(0xFF00DDFF, "[HEAP] Total: %lu KB | Used: %lu KB | Free: %lu KB\n",
                  s.total_bytes/1024, s.used_bytes/1024, s.free_bytes/1024);
    kprintf("[HEAP] Allocs: %lu | Frees: %lu | Expansions: %lu\n",
            s.alloc_count, s.free_count, s.expansions);
}
