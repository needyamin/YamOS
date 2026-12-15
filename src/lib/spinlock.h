/* YamKernel — Spinlock with optional lockdep hierarchy assertions */
#ifndef _LIB_SPINLOCK_H
#define _LIB_SPINLOCK_H

#include <nexus/types.h>
#include "../cpu/percpu.h"

/* Strict ascending lock acquisition hierarchy (lower rank must be acquired first) */
#define LOCK_RANK_NONE        0
#define LOCK_RANK_VFS         10
#define LOCK_RANK_MM_LIST     18
#define LOCK_RANK_MM          20
#define LOCK_RANK_PAGECACHE   25
#define LOCK_RANK_RECLAIM     28
#define LOCK_RANK_FILES       30
#define LOCK_RANK_OOM         32
#define LOCK_RANK_CGROUP      35
#define LOCK_RANK_TASK_TREE   40
#define LOCK_RANK_NET         42
#define LOCK_RANK_TCP         44
#define LOCK_RANK_YFW         46
#define LOCK_RANK_FUTEX       50
#define LOCK_RANK_PIPE        55
#define LOCK_RANK_EPOLL       58
#define LOCK_RANK_YAMRING     59
#define LOCK_RANK_WQ          60
#define LOCK_RANK_CHANNEL     62
#define LOCK_RANK_AUDIT       64
#define LOCK_RANK_RQ          70
#define LOCK_RANK_FATFS       72
#define LOCK_RANK_SLAB        75
#define LOCK_RANK_HEAP_BUCKET 76
#define LOCK_RANK_HEAP        80
#define LOCK_RANK_VMALLOC     82
#define LOCK_RANK_PMM         85
#define LOCK_RANK_GRAPH       88
#define LOCK_RANK_IOMMU       89
#define LOCK_RANK_BCACHE      90
#define LOCK_RANK_VBLK        91
#define LOCK_RANK_VSCSI       91
#define LOCK_RANK_NVME        91
#define LOCK_RANK_NIC         91
#define LOCK_RANK_TLB         92
#define LOCK_RANK_CONSOLE     95
#define LOCK_RANK_CONSOLE_SUB 96

typedef struct {
    volatile u32 locked;
    u8           rank;
    const char  *name;
} spinlock_t;

extern void vmm_service_tlb_shootdown_ipi(void);

#define SPINLOCK_INIT { 0, LOCK_RANK_NONE, "anon" }
#define SPINLOCK_NAMED_INIT(r, n) { 0, (r), (n) }

ALWAYS_INLINE void spin_init(spinlock_t *s) {
    s->locked = 0;
    s->rank   = LOCK_RANK_NONE;
    s->name   = "anon";
}

ALWAYS_INLINE void spin_init_ranked(spinlock_t *s, u8 rank, const char *name) {
    s->locked = 0;
    s->rank   = rank;
    s->name   = name ? name : "ranked";
}

ALWAYS_INLINE u64 spin_lock_irqsave(spinlock_t *s) {
    u64 flags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
#ifdef YAM_LOCKDEP
    lockdep_on_acquire(s->rank, s->name, false);
#endif
    while (__atomic_test_and_set(&s->locked, __ATOMIC_ACQUIRE)) {
        vmm_service_tlb_shootdown_ipi();
        __asm__ volatile ("pause");
    }
    return flags;
}

ALWAYS_INLINE u64 spin_lock_irqsave_nested(spinlock_t *s) {
    u64 flags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
#ifdef YAM_LOCKDEP
    lockdep_on_acquire(s->rank, s->name, true);
#endif
    while (__atomic_test_and_set(&s->locked, __ATOMIC_ACQUIRE)) {
        vmm_service_tlb_shootdown_ipi();
        __asm__ volatile ("pause");
    }
    return flags;
}

ALWAYS_INLINE void spin_unlock_irqrestore(spinlock_t *s, u64 flags) {
    __atomic_clear(&s->locked, __ATOMIC_RELEASE);
#ifdef YAM_LOCKDEP
    lockdep_on_release(s->rank, s->name);
#endif
    if (flags & 0x200) __asm__ volatile ("sti" ::: "memory");
}

ALWAYS_INLINE void spin_lock(spinlock_t *s) {
#ifdef YAM_LOCKDEP
    lockdep_on_acquire(s->rank, s->name, false);
#endif
    while (__atomic_test_and_set(&s->locked, __ATOMIC_ACQUIRE)) {
        vmm_service_tlb_shootdown_ipi();
        __asm__ volatile ("pause");
    }
}

ALWAYS_INLINE void spin_lock_nested(spinlock_t *s) {
#ifdef YAM_LOCKDEP
    lockdep_on_acquire(s->rank, s->name, true);
#endif
    while (__atomic_test_and_set(&s->locked, __ATOMIC_ACQUIRE)) {
        vmm_service_tlb_shootdown_ipi();
        __asm__ volatile ("pause");
    }
}

ALWAYS_INLINE bool spin_trylock(spinlock_t *s) {
    if (__atomic_test_and_set(&s->locked, __ATOMIC_ACQUIRE))
        return false;
#ifdef YAM_LOCKDEP
    lockdep_on_acquire(s->rank, s->name, false);
#endif
    return true;
}

ALWAYS_INLINE void spin_unlock(spinlock_t *s) {
    __atomic_clear(&s->locked, __ATOMIC_RELEASE);
#ifdef YAM_LOCKDEP
    lockdep_on_release(s->rank, s->name);
#endif
}

#endif
