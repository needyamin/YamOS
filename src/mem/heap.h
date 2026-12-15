/* ============================================================================
 * YamKernel — Kernel Heap & Unbounded vmalloc
 * Phase 4: Unbounded virtual vmalloc (VMALLOC_BASE..VMALLOC_END) + size-class
 *          buckets + auto-expanding heap without fixed region limits.
 * ============================================================================ */

#ifndef _MEM_HEAP_H
#define _MEM_HEAP_H

#include <nexus/types.h>

#define VMALLOC_BASE 0xFFFFE20000000000ULL
#define VMALLOC_END  0xFFFFEA0000000000ULL  /* 8 TiB kernel vmalloc aperture */

void  heap_init(void);

/* Unbounded virtual allocator (page-granular PMM backing + guard page) */
void *vmalloc(usize size);
void  vfree(void *ptr);
u64   vmalloc_used_bytes(void);

/* Legacy debug check for HHDM heap pages (empty when heap uses vmalloc) */
u64   heap_phys_base(void);
u64   heap_phys_end(void);
bool  heap_phys_contains(u64 phys);

void *kmalloc(usize size);
void *kcalloc(usize count, usize size);
void *krealloc(void *ptr, usize new_size);
void *kmemalign(usize alignment, usize size);
void  kfree(void *ptr);
usize ksize(void *ptr);   /* Query usable size of allocation */

/* Statistics */
typedef struct {
    u64 total_bytes;
    u64 used_bytes;
    u64 free_bytes;
    u64 alloc_count;
    u64 free_count;
    u64 expansions;
    u64 vmalloc_bytes;
} heap_stats_t;

void heap_get_stats(heap_stats_t *out);
void heap_print_stats(void);

#endif /* _MEM_HEAP_H */
