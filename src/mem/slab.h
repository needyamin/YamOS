/* YamKernel — Per-CPU SLUB Magazine Slab Allocator (Phase 4) */
#ifndef _MEM_SLAB_H
#define _MEM_SLAB_H

#include <nexus/types.h>

typedef struct kmem_cache kmem_cache_t;

kmem_cache_t *kmem_cache_create(const char *name, usize obj_size, usize align);
void         *kmem_cache_alloc(kmem_cache_t *c);
void          kmem_cache_free(kmem_cache_t *c, void *obj);
void          kmem_cache_stats(const kmem_cache_t *c, u64 *out_alloc, u64 *out_free);
void          kmem_cache_shrink(kmem_cache_t *c);   /* Return empty slabs to PMM */
void          kmem_cache_destroy(kmem_cache_t *c);  /* Remove cache entirely */
void          slab_get_totals(u64 *out_active_caches, u64 *out_slab_pages);

#endif
