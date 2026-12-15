/* ============================================================================
 * YamKernel — Per-CPU SLUB Magazine Allocator (Phase 4)
 * Uses vmemmap page_t slab metadata (zero kmalloc slab headers) and lockless
 * per-CPU object magazines for fast-path SMP scaling.
 * ============================================================================ */

#include "slab.h"
#include "pmm.h"
#include "vmm.h"
#include "heap.h"
#include "../lib/string.h"
#include "../lib/spinlock.h"
#include "../lib/kprintf.h"
#include "../cpu/percpu.h"
#include "../cpu/smp.h"

#define MAGAZINE_SIZE  32u
#define MAGAZINE_BATCH 16u
#define MAX_SLAB_CPUS  256u
#define MAX_CACHES     64

typedef struct {
    void *objects[MAGAZINE_SIZE];
    u32   count;
    u32   _pad;
} magazine_t;

struct kmem_cache {
    const char *name;
    usize       obj_size;
    usize       align;
    u8          slab_order;
    page_t     *partial;    /* Slabs with both free and used objects */
    page_t     *full;       /* Slabs with 0 free objects */
    page_t     *empty;      /* Slabs with all objects free */
    magazine_t *cpu_mags;   /* Per-CPU fast magazines */
    u32         mag_count;
    magazine_t  cpu0_fallback;
    u64         alloc_count;
    u64         free_count;
    u64         slab_pages;
    spinlock_t  lock;
    bool        active;
};

static kmem_cache_t cache_pool[MAX_CACHES];
static u32 cache_count = 0;
static spinlock_t cache_pool_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_SLAB, "slab_pool");

static inline u64 slub_irq_save(void) {
    u64 flags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

static inline void slub_irq_restore(u64 flags) {
    if (flags & 0x200ULL) __asm__ volatile ("sti" ::: "memory");
}

static inline u32 slub_cpu_id(void) {
    u32 cpu = percpu_is_ready() ? percpu_current_id() : 0;
    return (cpu < MAX_SLAB_CPUS) ? cpu : 0;
}

static void slub_list_push(page_t **head, page_t *pg) {
    pg->lru_prev = NULL;
    pg->lru_next = *head;
    if (*head) (*head)->lru_prev = pg;
    *head = pg;
}

static void slub_list_remove(page_t **head, page_t *pg) {
    if (pg->lru_prev) pg->lru_prev->lru_next = pg->lru_next;
    else *head = pg->lru_next;
    if (pg->lru_next) pg->lru_next->lru_prev = pg->lru_prev;
    pg->lru_next = NULL;
    pg->lru_prev = NULL;
}

static bool slab_grow_locked(kmem_cache_t *c) {
    mem_zone_type_t pref = ZONE_DMA32;
    const mem_zone_t *zn = pmm_get_zone(ZONE_NORMAL);
    if (zn && zn->total_pages > 0) pref = ZONE_NORMAL;

    u64 phys = pmm_alloc_order(c->slab_order, pref, false);
    if (!phys) return false;

    u64 slab_bytes = PAGE_SIZE << c->slab_order;
    void *base = vmm_phys_to_virt(phys);
    memset(base, 0, slab_bytes);

    page_t *pg = pmm_get_page(phys);
    if (!pg) {
        pmm_free_order(phys, c->slab_order);
        return false;
    }

    u32 total = (u32)(slab_bytes / c->obj_size);
    if (total == 0) {
        pmm_free_order(phys, c->slab_order);
        return false;
    }

    pg->flags |= PAGE_FLAG_SLAB;
    pg->slab_cache = c;
    pg->slab_freelist = NULL;
    pg->slab.inuse = 0;
    pg->slab.objects = total;

    for (u32 i = total; i > 0; i--) {
        void *obj = (u8 *)base + (usize)(i - 1) * c->obj_size;
        *(void **)obj = pg->slab_freelist;
        pg->slab_freelist = obj;
    }

    slub_list_push(&c->empty, pg);
    c->slab_pages += (1ULL << c->slab_order);
    return true;
}

static void *slub_alloc_from_slab_locked(kmem_cache_t *c) {
    page_t *pg = c->partial;
    if (!pg) {
        if (!c->empty && !slab_grow_locked(c)) return NULL;
        pg = c->empty;
        if (!pg) return NULL;
        slub_list_remove(&c->empty, pg);
        if (pg->slab.objects > 1) slub_list_push(&c->partial, pg);
        else slub_list_push(&c->full, pg);
    }

    void *obj = pg->slab_freelist;
    if (!obj) return NULL;
    pg->slab_freelist = *(void **)obj;
    pg->slab.inuse++;

    if (pg->slab.inuse >= pg->slab.objects) {
        if (pg->slab.objects > 1) {
            slub_list_remove(&c->partial, pg);
            slub_list_push(&c->full, pg);
        }
    }
    return obj;
}

static void slub_free_to_slab_locked(kmem_cache_t *c, void *obj) {
    u64 slab_mask = (PAGE_SIZE << c->slab_order) - 1;
    u64 slab_vaddr = (u64)(uintptr_t)obj & ~slab_mask;
    u64 phys = vmm_virt_hhdm_to_phys((void *)slab_vaddr);
    page_t *pg = pmm_get_page(phys);
    if (!pg || !(pg->flags & PAGE_FLAG_SLAB) || pg->slab_cache != c) {
        return;
    }

    bool was_full = (pg->slab.inuse >= pg->slab.objects);
    *(void **)obj = pg->slab_freelist;
    pg->slab_freelist = obj;
    if (pg->slab.inuse > 0) pg->slab.inuse--;

    if (pg->slab.inuse == 0) {
        if (was_full) slub_list_remove(&c->full, pg);
        else slub_list_remove(&c->partial, pg);
        slub_list_push(&c->empty, pg);
    } else if (was_full) {
        slub_list_remove(&c->full, pg);
        slub_list_push(&c->partial, pg);
    }
}

kmem_cache_t *kmem_cache_create(const char *name, usize obj_size, usize align) {
    if (obj_size < sizeof(void *)) obj_size = sizeof(void *);
    if (align < 8) align = 8;
    obj_size = (obj_size + align - 1) & ~(align - 1);

    u8 order = 0;
    while ((PAGE_SIZE << order) < obj_size * 4 && order < 3) {
        order++;
    }
    while ((PAGE_SIZE << order) < obj_size && order < BUDDY_MAX_ORDER) {
        order++;
    }

    u32 ncpus = smp_cpu_count();
    if (ncpus < 1) ncpus = 1;
    if (ncpus > MAX_SLAB_CPUS) ncpus = MAX_SLAB_CPUS;
    magazine_t *mags = (magazine_t *)vmalloc((usize)ncpus * sizeof(magazine_t));

    u64 f = spin_lock_irqsave(&cache_pool_lock);
    if (cache_count >= MAX_CACHES) {
        spin_unlock_irqrestore(&cache_pool_lock, f);
        if (mags) vfree(mags);
        return NULL;
    }
    kmem_cache_t *c = &cache_pool[cache_count++];
    memset(c, 0, sizeof(*c));
    c->name = name;
    c->obj_size = obj_size;
    c->align = align;
    c->slab_order = order;
    c->cpu_mags = mags ? mags : &c->cpu0_fallback;
    c->mag_count = mags ? ncpus : 1;
    c->active = true;
    spin_init_ranked(&c->lock, LOCK_RANK_SLAB, name ? name : "slab");
    spin_unlock_irqrestore(&cache_pool_lock, f);

    kprintf_color(0xFF00FF88, "[SLAB] cache '%s' obj=%lu align=%lu order=%u mags=%u\n",
                  name, obj_size, align, (unsigned)order, c->mag_count);
    return c;
}

void *kmem_cache_alloc(kmem_cache_t *c) {
    if (!c) return NULL;

    u64 irq = slub_irq_save();
    u32 cpu = slub_cpu_id();
    if (cpu < c->mag_count) {
        magazine_t *mag = &c->cpu_mags[cpu];
        if (mag->count == 0) {
            slub_irq_restore(irq);
            void *batch[MAGAZINE_BATCH];
            u32 got = 0;
            u64 f = spin_lock_irqsave(&c->lock);
            while (got < MAGAZINE_BATCH) {
                void *o = slub_alloc_from_slab_locked(c);
                if (!o) break;
                batch[got++] = o;
            }
            spin_unlock_irqrestore(&c->lock, f);
            if (got == 0) return NULL;

            irq = slub_irq_save();
            cpu = slub_cpu_id();
            mag = &c->cpu_mags[cpu];
            u32 start = 0;
            void *ret = batch[0];
            start = 1;
            for (u32 i = start; i < got; i++) {
                if (mag->count < MAGAZINE_SIZE) {
                    mag->objects[mag->count++] = batch[i];
                } else {
                    slub_irq_restore(irq);
                    u64 ff = spin_lock_irqsave(&c->lock);
                    slub_free_to_slab_locked(c, batch[i]);
                    spin_unlock_irqrestore(&c->lock, ff);
                    irq = slub_irq_save();
                    cpu = slub_cpu_id();
                    mag = &c->cpu_mags[cpu];
                }
            }
            slub_irq_restore(irq);
            __atomic_fetch_add(&c->alloc_count, 1, __ATOMIC_RELAXED);
            memset(ret, 0, c->obj_size);
            return ret;
        }
        void *o = mag->objects[--mag->count];
        slub_irq_restore(irq);
        __atomic_fetch_add(&c->alloc_count, 1, __ATOMIC_RELAXED);
        memset(o, 0, c->obj_size);
        return o;
    }
    slub_irq_restore(irq);

    u64 f = spin_lock_irqsave(&c->lock);
    void *o = slub_alloc_from_slab_locked(c);
    spin_unlock_irqrestore(&c->lock, f);
    if (o) {
        __atomic_fetch_add(&c->alloc_count, 1, __ATOMIC_RELAXED);
        memset(o, 0, c->obj_size);
    }
    return o;
}

void kmem_cache_free(kmem_cache_t *c, void *obj) {
    if (!c || !obj) return;

    u64 irq = slub_irq_save();
    u32 cpu = slub_cpu_id();
    if (cpu < c->mag_count) {
        magazine_t *mag = &c->cpu_mags[cpu];
        if (mag->count < MAGAZINE_SIZE) {
            mag->objects[mag->count++] = obj;
            slub_irq_restore(irq);
            __atomic_fetch_add(&c->free_count, 1, __ATOMIC_RELAXED);
            return;
        }
        /* Flush half of the full magazine back to slabs */
        void *flush_buf[MAGAZINE_BATCH];
        u32 nflush = 0;
        while (nflush < MAGAZINE_BATCH && mag->count > 0) {
            flush_buf[nflush++] = mag->objects[--mag->count];
        }
        mag->objects[mag->count++] = obj;
        slub_irq_restore(irq);

        u64 f = spin_lock_irqsave(&c->lock);
        for (u32 i = 0; i < nflush; i++) {
            slub_free_to_slab_locked(c, flush_buf[i]);
        }
        spin_unlock_irqrestore(&c->lock, f);
        __atomic_fetch_add(&c->free_count, 1, __ATOMIC_RELAXED);
        return;
    }
    slub_irq_restore(irq);

    u64 f = spin_lock_irqsave(&c->lock);
    slub_free_to_slab_locked(c, obj);
    spin_unlock_irqrestore(&c->lock, f);
    __atomic_fetch_add(&c->free_count, 1, __ATOMIC_RELAXED);
}

void kmem_cache_stats(const kmem_cache_t *c, u64 *a, u64 *fr) {
    if (!c) return;
    if (a)  *a  = __atomic_load_n(&c->alloc_count, __ATOMIC_RELAXED);
    if (fr) *fr = __atomic_load_n(&c->free_count, __ATOMIC_RELAXED);
}

void kmem_cache_shrink(kmem_cache_t *c) {
    if (!c) return;
    u64 f = spin_lock_irqsave(&c->lock);
    while (c->empty) {
        page_t *pg = c->empty;
        slub_list_remove(&c->empty, pg);
        pg->flags &= ~PAGE_FLAG_SLAB;
        pg->slab_cache = NULL;
        pg->slab_freelist = NULL;
        u64 phys = page_to_phys(pg);
        u64 npages = 1ULL << c->slab_order;
        if (c->slab_pages >= npages) c->slab_pages -= npages;
        else c->slab_pages = 0;
        pmm_free_order(phys, c->slab_order);
    }
    spin_unlock_irqrestore(&c->lock, f);
}

void kmem_cache_destroy(kmem_cache_t *c) {
    if (!c) return;
    kmem_cache_shrink(c);
    if (c->cpu_mags && c->cpu_mags != &c->cpu0_fallback) {
        vfree(c->cpu_mags);
    }
    c->cpu_mags = NULL;
    c->mag_count = 0;
    c->active = false;
}

void slab_get_totals(u64 *out_active_caches, u64 *out_slab_pages) {
    u64 ac = 0, sp = 0;
    u64 f = spin_lock_irqsave(&cache_pool_lock);
    for (u32 i = 0; i < cache_count; i++) {
        if (cache_pool[i].active) {
            ac++;
            sp += cache_pool[i].slab_pages;
        }
    }
    spin_unlock_irqrestore(&cache_pool_lock, f);
    if (out_active_caches) *out_active_caches = ac;
    if (out_slab_pages) *out_slab_pages = sp;
}
