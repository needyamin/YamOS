/* ============================================================================
 * YamKernel — Kernel Heap & Unbounded vmalloc (Phase 4)
 * Size-class buckets for small allocs, free-list for large, unbounded vmalloc
 * ============================================================================ */

#include "heap.h"
#include "pmm.h"
#include "vmm.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"

typedef struct heap_block {
    usize              size;
    bool               free;
    struct heap_block *next;
    struct heap_block *prev;
    u32                magic;
    u32                _pad[3];
} heap_block_t;

#define HEAP_MAGIC  0xDEADBEEF
#define HEAP_ALIGN  16
#define HEAP_INITIAL_BYTES (8ULL * 1024ULL * 1024ULL)   /* 8 MiB initial heap */
#define HEAP_EXPAND_BYTES  (16ULL * 1024ULL * 1024ULL)  /* 16 MiB per expansion */

/* Size-class buckets for O(1) small allocation */
#define BUCKET_COUNT    10
#define BUCKET_MAX_SIZE 4096
static const usize bucket_sizes[BUCKET_COUNT] = {
    8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096
};

typedef struct bucket_hdr {
    union {
        struct {
            u32 magic;
            u32 bucket;
        };
        u64 next;
    };
    u32 _pad[2];
} bucket_hdr_t;

#define BUCKET_TAG_MAGIC 0xB00BFADEu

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
static spinlock_t heap_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_HEAP, "heap");

/* ---- Unbounded vmalloc virtual aperture state ---- */
typedef struct vm_free_range {
    u64                   start;
    u64                   size; /* bytes including trailing guard page */
    struct vm_free_range *next;
} vm_free_range_t;

#define VM_NODE_POOL_CAP 512
static vm_free_range_t  g_vm_nodes[VM_NODE_POOL_CAP];
static vm_free_range_t *g_vm_free_nodes = NULL;
static vm_free_range_t *g_vm_free_list  = NULL;
static bool             g_vm_nodes_init = false;
static u64              g_vmalloc_cursor = VMALLOC_BASE;
static u64              g_vmalloc_used_bytes = 0;
static spinlock_t       g_vmalloc_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_VMALLOC, "vmalloc");

/* Statistics */
static u64 stat_alloc_count = 0;
static u64 stat_free_count = 0;
static u64 stat_expansions = 0;

static inline usize align_up(usize val, usize align) {
    return (val + align - 1) & ~(align - 1);
}

static void vm_nodes_ensure_init(void) {
    if (g_vm_nodes_init) return;
    for (u32 i = 0; i < VM_NODE_POOL_CAP - 1; i++) {
        g_vm_nodes[i].next = &g_vm_nodes[i + 1];
    }
    g_vm_nodes[VM_NODE_POOL_CAP - 1].next = NULL;
    g_vm_free_nodes = &g_vm_nodes[0];
    g_vm_nodes_init = true;
}

static vm_free_range_t *vm_node_alloc(void) {
    vm_nodes_ensure_init();
    vm_free_range_t *n = g_vm_free_nodes;
    if (n) g_vm_free_nodes = n->next;
    return n;
}

static void vm_node_free(vm_free_range_t *n) {
    if (!n) return;
    n->next = g_vm_free_nodes;
    g_vm_free_nodes = n;
}

void *vmalloc(usize size) {
    if (size == 0) return NULL;
    usize aligned = align_up(size, PAGE_SIZE);
    u64 npages = aligned >> PAGE_SHIFT;
    u64 va_span = (npages + 1) * PAGE_SIZE; /* +1 unmapped trailing guard page */

    u64 f = spin_lock_irqsave(&g_vmalloc_lock);
    vm_nodes_ensure_init();

    u64 va = 0;
    vm_free_range_t **pp = &g_vm_free_list;
    while (*pp) {
        vm_free_range_t *cur = *pp;
        if (cur->size >= va_span) {
            va = cur->start;
            if (cur->size == va_span) {
                *pp = cur->next;
                vm_node_free(cur);
            } else {
                cur->start += va_span;
                cur->size  -= va_span;
            }
            break;
        }
        pp = &cur->next;
    }

    if (va == 0) {
        if (g_vmalloc_cursor + va_span > VMALLOC_END ||
            g_vmalloc_cursor + va_span < g_vmalloc_cursor) {
            spin_unlock_irqrestore(&g_vmalloc_lock, f);
            return NULL;
        }
        va = g_vmalloc_cursor;
        g_vmalloc_cursor += va_span;
    }

    u64 *kpml4 = vmm_get_kernel_pml4();
    u64 mapped = 0;
    bool ok = true;
    for (u64 i = 0; i < npages; i++) {
        u64 phys = pmm_alloc_page();
        if (!phys) {
            ok = false;
            break;
        }
        if (!vmm_map_page_noshot(kpml4, va + i * PAGE_SIZE, phys,
                                 VMM_FLAG_WRITE | VMM_FLAG_GLOBAL | VMM_FLAG_NX)) {
            pmm_free_page(phys);
            ok = false;
            break;
        }
        page_t *pg = pmm_get_page(phys);
        if (pg) pg->private_data = (i == 0) ? npages : 0;
        mapped++;
    }

    if (!ok) {
        for (u64 i = 0; i < mapped; i++) {
            u64 pva = va + i * PAGE_SIZE;
            u64 phys = vmm_virt_to_phys(kpml4, pva);
            vmm_unmap_page_noshot(kpml4, pva);
            if (phys) pmm_free_page(phys & ~0xFFFULL);
        }
        if (mapped > 0) {
            vmm_shootdown_mm_range(NULL, va, va + mapped * PAGE_SIZE, false);
        }
        vm_free_range_t *node = vm_node_alloc();
        if (node) {
            node->start = va;
            node->size  = va_span;
            node->next  = g_vm_free_list;
            g_vm_free_list = node;
        }
        spin_unlock_irqrestore(&g_vmalloc_lock, f);
        return NULL;
    }

    g_vmalloc_used_bytes += aligned;
    spin_unlock_irqrestore(&g_vmalloc_lock, f);

    vmm_shootdown_mm_range(NULL, va, va + aligned, false);
    memset((void *)va, 0, aligned);
    return (void *)va;
}

void vfree(void *ptr) {
    if (!ptr) return;
    u64 va = (u64)(uintptr_t)ptr;
    if (va < VMALLOC_BASE || va >= VMALLOC_END || (va & (PAGE_SIZE - 1)) != 0) return;

    u64 f = spin_lock_irqsave(&g_vmalloc_lock);
    u64 *kpml4 = vmm_get_kernel_pml4();
    u64 phys0 = vmm_virt_to_phys(kpml4, va);
    if (!phys0) {
        spin_unlock_irqrestore(&g_vmalloc_lock, f);
        return;
    }
    page_t *pg0 = pmm_get_page(phys0 & ~0xFFFULL);
    u64 npages = pg0 ? pg0->private_data : 0;
    if (npages == 0) {
        spin_unlock_irqrestore(&g_vmalloc_lock, f);
        return;
    }

    u64 freed_bytes = npages * PAGE_SIZE;
    for (u64 i = 0; i < npages; i++) {
        u64 pva = va + i * PAGE_SIZE;
        u64 phys = vmm_virt_to_phys(kpml4, pva);
        vmm_unmap_page_noshot(kpml4, pva);
        if (phys) pmm_free_page(phys & ~0xFFFULL);
    }
    if (g_vmalloc_used_bytes >= freed_bytes) g_vmalloc_used_bytes -= freed_bytes;
    else g_vmalloc_used_bytes = 0;

    /* Return VA range (including trailing guard page) and coalesce if adjacent */
    u64 span = (npages + 1) * PAGE_SIZE;
    vm_free_range_t **pp = &g_vm_free_list;
    vm_free_range_t *prev = NULL;
    while (*pp && (*pp)->start < va) {
        prev = *pp;
        pp = &(*pp)->next;
    }
    vm_free_range_t *cur = *pp;
    if (prev && prev->start + prev->size == va) {
        prev->size += span;
        if (cur && prev->start + prev->size == cur->start) {
            prev->size += cur->size;
            prev->next = cur->next;
            vm_node_free(cur);
        }
    } else if (cur && va + span == cur->start) {
        cur->start = va;
        cur->size += span;
    } else {
        vm_free_range_t *node = vm_node_alloc();
        if (node) {
            node->start = va;
            node->size  = span;
            node->next  = cur;
            *pp = node;
        }
    }
    spin_unlock_irqrestore(&g_vmalloc_lock, f);

    vmm_shootdown_mm_range(NULL, va, va + freed_bytes, false);
}

u64 vmalloc_used_bytes(void) {
    return __atomic_load_n(&g_vmalloc_used_bytes, __ATOMIC_RELAXED);
}

u64 heap_phys_base(void) { return 0; }
u64 heap_phys_end(void) { return 0; }
bool heap_phys_contains(u64 phys) { (void)phys; return false; }

static int bucket_index(usize size) {
    for (int i = 0; i < BUCKET_COUNT; i++) {
        if (size <= bucket_sizes[i]) return i;
    }
    return -1;
}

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

static void bucket_refill(int idx) {
    usize obj_size = bucket_sizes[idx];
    usize stride = align_up(obj_size + sizeof(bucket_hdr_t), 16);
    if (stride < sizeof(bucket_hdr_t) + sizeof(bucket_hdr_t))
        stride = 2 * sizeof(bucket_hdr_t);

    usize page_alloc = PAGE_SIZE;
    if (page_alloc < stride) page_alloc = align_up(stride * 4u, PAGE_SIZE);
    u64 hf = spin_lock_irqsave(&heap_lock);
    void *block = heap_alloc_raw(page_alloc);
    spin_unlock_irqrestore(&heap_lock, hf);
    if (!block) return;

    usize count = page_alloc / stride;
    u8 *usable = (u8 *)block;
    for (usize i = 0; i < count; i++) {
        bucket_hdr_t *obj = (bucket_hdr_t *)(usable + i * stride);
        obj->next = (u64)(uintptr_t)buckets[idx];
        buckets[idx] = obj;
    }
}

static bool heap_expand_for(usize min_payload) {
    usize need = align_up(min_payload + sizeof(heap_block_t) + HEAP_ALIGN, PAGE_SIZE);
    usize new_size = (need > HEAP_EXPAND_BYTES) ? need : (usize)HEAP_EXPAND_BYTES;

    void *new_mem = vmalloc(new_size);
    if (!new_mem && need < new_size) {
        new_size = need;
        new_mem = vmalloc(new_size);
    }
    if (!new_mem) return false;

    u64 new_base = (u64)(uintptr_t)new_mem;
    heap_block_t *new_block = (heap_block_t *)new_base;
    new_block->size  = new_size - sizeof(heap_block_t);
    new_block->free  = true;
    new_block->magic = HEAP_MAGIC;
    new_block->prev  = NULL;
    new_block->next  = NULL;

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

    kprintf_color(0xFF00FF88, "[HEAP] vmalloc expanded +%lu KB (total %lu KB)\n",
                  new_size / 1024, heap_size / 1024);
    return true;
}

void heap_init(void) {
    vmm_prealloc_kernel_pdpts();

    void *init_mem = vmalloc(HEAP_INITIAL_BYTES);
    if (!init_mem) {
        kprintf_color(0xFFFF3333, "[HEAP] FATAL: Cannot vmalloc initial heap!\n");
        return;
    }

    heap_base = (u64)(uintptr_t)init_mem;
    heap_size = HEAP_INITIAL_BYTES;
    heap_end  = heap_base + heap_size;

    heap_head = (heap_block_t *)heap_base;
    heap_head->size  = heap_size - sizeof(heap_block_t);
    heap_head->free  = true;
    heap_head->next  = NULL;
    heap_head->prev  = NULL;
    heap_head->magic = HEAP_MAGIC;

    for (int i = 0; i < BUCKET_COUNT; i++) {
        buckets[i] = NULL;
        spin_init_ranked(&bucket_locks[i], LOCK_RANK_HEAP_BUCKET, "heap_bucket");
    }

    kprintf_color(0xFF00FF88, "[HEAP] Initialized: %lu KB at vmalloc 0x%lx (unbounded)\n",
                  heap_size / 1024, heap_base);
}

extern void kasan_record_violation(const char *kind, const void *ptr);

#ifdef YAM_KASAN
#define KASAN_RZ_SIZE     16u
#define KASAN_RZ_FILL     0xFAu
#define KASAN_FREE_FILL   0xFBu
#define KASAN_HDR_MAGIC   0x4B4153414E303031ULL
typedef struct {
    u64 magic;
    u64 req_size;
} kasan_hdr_t;
#endif

void *kmalloc(usize size) {
    if (size == 0) return NULL;
#ifdef YAM_KASAN
    usize total = sizeof(kasan_hdr_t) + KASAN_RZ_SIZE + size + KASAN_RZ_SIZE;
    total = align_up(total, HEAP_ALIGN);
    u64 kf = spin_lock_irqsave(&heap_lock);
kasan_retry:;
    u8 *base = (u8 *)heap_alloc_raw(total);
    if (!base) {
        if (heap_expand_for(total)) goto kasan_retry;
        spin_unlock_irqrestore(&heap_lock, kf);
        return NULL;
    }
    spin_unlock_irqrestore(&heap_lock, kf);
    kasan_hdr_t *kh = (kasan_hdr_t *)base;
    kh->magic = KASAN_HDR_MAGIC;
    kh->req_size = size;
    memset(base + sizeof(kasan_hdr_t), KASAN_RZ_FILL, KASAN_RZ_SIZE);
    u8 *user_ptr = base + sizeof(kasan_hdr_t) + KASAN_RZ_SIZE;
    memset(user_ptr, 0, size);
    memset(user_ptr + size, KASAN_RZ_FILL, KASAN_RZ_SIZE);
    __atomic_fetch_add(&stat_alloc_count, 1, __ATOMIC_RELAXED);
    return user_ptr;
#endif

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
            __atomic_fetch_add(&stat_alloc_count, 1, __ATOMIC_RELAXED);
            return (void *)(obj + 1);
        }
        spin_unlock_irqrestore(&bucket_locks[bidx], f);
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
            __atomic_fetch_add(&stat_alloc_count, 1, __ATOMIC_RELAXED);
            spin_unlock_irqrestore(&heap_lock, f);
            return (void *)((u8 *)block + sizeof(heap_block_t));
        }
        block = block->next;
    }

    if (heap_expand_for(size)) goto retry;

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

static bucket_hdr_t *bucket_hdr_of(void *ptr) {
    bucket_hdr_t *hdr = (bucket_hdr_t *)((u8 *)ptr - sizeof(bucket_hdr_t));
    if (hdr->magic != BUCKET_TAG_MAGIC) return NULL;
    if (hdr->bucket >= BUCKET_COUNT) return NULL;
    return hdr;
}

void kfree(void *ptr) {
    if (!ptr) return;

    aligned_tag_t *at = (aligned_tag_t *)((u8 *)ptr - sizeof(aligned_tag_t));
    if (at->magic == ALIGNED_TAG_MAGIC) {
        kfree((void *)(uintptr_t)at->base);
        return;
    }

#ifdef YAM_KASAN
    kasan_hdr_t *kh = (kasan_hdr_t *)((u8 *)ptr - KASAN_RZ_SIZE - sizeof(kasan_hdr_t));
    if (kh->magic == KASAN_HDR_MAGIC) {
        u8 *rz_pre = (u8 *)ptr - KASAN_RZ_SIZE;
        u8 *rz_post = (u8 *)ptr + kh->req_size;
        for (u32 i = 0; i < KASAN_RZ_SIZE; i++) {
            if (rz_pre[i] != KASAN_RZ_FILL) {
                kasan_record_violation("left_redzone_overflow", ptr);
                break;
            }
        }
        for (u32 i = 0; i < KASAN_RZ_SIZE; i++) {
            if (rz_post[i] != KASAN_RZ_FILL) {
                kasan_record_violation("right_redzone_overflow", ptr);
                break;
            }
        }
        kh->magic = 0xDEADBEEFCAFEBABEULL;
        memset(ptr, KASAN_FREE_FILL, kh->req_size);
        ptr = (void *)kh;
    } else if (kh->magic == 0xDEADBEEFCAFEBABEULL) {
        kasan_record_violation("double_free", ptr);
        return;
    }
#endif

    bucket_hdr_t *hdr = bucket_hdr_of(ptr);
    if (hdr) {
        u32 bidx = hdr->bucket;
        u64 f = spin_lock_irqsave(&bucket_locks[bidx]);
        hdr->next = (u64)(uintptr_t)buckets[bidx];
        buckets[bidx] = hdr;
        spin_unlock_irqrestore(&bucket_locks[bidx], f);
        __atomic_fetch_add(&stat_free_count, 1, __ATOMIC_RELAXED);
        return;
    }

    u64 f = spin_lock_irqsave(&heap_lock);
    heap_block_t *block = (heap_block_t *)((u8 *)ptr - sizeof(heap_block_t));

    if (block->magic != HEAP_MAGIC) {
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
    __atomic_fetch_add(&stat_free_count, 1, __ATOMIC_RELAXED);

    /* Coalesce only with virtually contiguous neighbor blocks (never across vmalloc guard pages) */
    if (block->next && block->next->free &&
        ((u8 *)block + sizeof(heap_block_t) + block->size == (u8 *)block->next)) {
        block->size += sizeof(heap_block_t) + block->next->size;
        block->next = block->next->next;
        if (block->next) block->next->prev = block;
    }
    if (block->prev && block->prev->free &&
        ((u8 *)block->prev + sizeof(heap_block_t) + block->prev->size == (u8 *)block)) {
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
#ifdef YAM_KASAN
    kasan_hdr_t *kh = (kasan_hdr_t *)((u8 *)ptr - KASAN_RZ_SIZE - sizeof(kasan_hdr_t));
    if (kh->magic == KASAN_HDR_MAGIC) return (usize)kh->req_size;
#endif
    bucket_hdr_t *hdr = bucket_hdr_of(ptr);
    if (hdr) return bucket_sizes[hdr->bucket];
    heap_block_t *block = (heap_block_t *)((u8 *)ptr - sizeof(heap_block_t));
    if (block->magic != HEAP_MAGIC) return 0;
    return block->size;
}

void heap_get_stats(heap_stats_t *out) {
    if (!out) return;
    u64 f = spin_lock_irqsave(&heap_lock);
    out->total_bytes = heap_size;
    out->alloc_count = stat_alloc_count;
    out->free_count = stat_free_count;
    out->expansions = stat_expansions;
    out->vmalloc_bytes = vmalloc_used_bytes();
    out->used_bytes = 0;
    out->free_bytes = 0;
    for (heap_block_t *b = heap_head; b; b = b->next) {
        if (b->free) out->free_bytes += b->size;
        else out->used_bytes += b->size;
    }
    spin_unlock_irqrestore(&heap_lock, f);
}

void heap_print_stats(void) {
    heap_stats_t s;
    heap_get_stats(&s);
    kprintf_color(0xFF00DDFF, "\n[HEAP] === Kernel Heap Statistics ===\n");
    kprintf("  Total: %lu KB | Used: %lu KB | Free: %lu KB | vmalloc: %lu KB\n",
            s.total_bytes / 1024, s.used_bytes / 1024, s.free_bytes / 1024,
            s.vmalloc_bytes / 1024);
    kprintf("  Allocs: %lu | Frees: %lu | Expansions: %lu\n",
            s.alloc_count, s.free_count, s.expansions);
}
