/* YamKernel — Per-CPU storage (GS-relative) & Lockdep verification */
#include "percpu.h"
#include "msr.h"
#include "../../mem/heap.h"
#include "../../lib/string.h"
#include "../../lib/kprintf.h"
#include <nexus/panic.h>

#define MAX_CPUS 1024
static percpu_t  bsp_percpu;
static percpu_t *g_percpu_ptrs[MAX_CPUS];
static volatile bool g_percpu_ready = false;
static volatile bool g_lockdep_enabled = true;

static inline percpu_t *percpu_try_current(void) {
    if (!__atomic_load_n(&g_percpu_ready, __ATOMIC_ACQUIRE)) return NULL;
    u64 gs = rdmsr(MSR_GS_BASE);
    if (gs < 0xFFFF800000000000ULL) return NULL;
    return (percpu_t *)(uintptr_t)gs;
}

void percpu_init(u32 cpu_id, u32 apic_id) {
    if (cpu_id >= MAX_CPUS) return;
    percpu_t *p = g_percpu_ptrs[cpu_id];
    if (!p) {
        p = (cpu_id == 0) ? &bsp_percpu : (percpu_t *)kmalloc(sizeof(percpu_t));
        if (!p) p = &bsp_percpu;
        g_percpu_ptrs[cpu_id] = p;
    }
    memset(p, 0, sizeof(*p));
    p->cpu_id = cpu_id;
    p->apic_id = apic_id;
    wrmsr(MSR_GS_BASE, (u64)p);
    wrmsr(MSR_KERNEL_GS_BASE, 0);   /* user GS = 0; SWAPGS flips kernel<->user */
    __atomic_store_n(&g_percpu_ready, true, __ATOMIC_RELEASE);
}

percpu_t *percpu_alloc_ap(u32 cpu_id, u32 apic_id) {
    if (cpu_id >= MAX_CPUS) return NULL;
    if (!g_percpu_ptrs[cpu_id]) {
        percpu_t *p = (percpu_t *)kmalloc(sizeof(percpu_t));
        if (!p) return NULL;
        memset(p, 0, sizeof(*p));
        p->cpu_id = cpu_id;
        p->apic_id = apic_id;
        g_percpu_ptrs[cpu_id] = p;
    }
    return g_percpu_ptrs[cpu_id];
}

percpu_t *percpu_get(u32 cpu_id) {
    if (cpu_id >= MAX_CPUS) return NULL;
    return g_percpu_ptrs[cpu_id];
}

void percpu_set_kernel_rsp(u64 rsp) {
    percpu_t *p = this_cpu();
    if (p) p->kernel_rsp = rsp;
}

void percpu_preempt_inc(void) {
    percpu_t *p = percpu_try_current();
    if (p) __atomic_fetch_add(&p->preempt_count, 1, __ATOMIC_RELAXED);
}

void percpu_preempt_dec(void) {
    percpu_t *p = percpu_try_current();
    if (p && p->preempt_count > 0)
        __atomic_fetch_sub(&p->preempt_count, 1, __ATOMIC_RELAXED);
}

percpu_t *this_cpu(void) {
    return (percpu_t *)rdmsr(MSR_GS_BASE);
}

bool percpu_is_ready(void) {
    return __atomic_load_n(&g_percpu_ready, __ATOMIC_ACQUIRE);
}

u32 percpu_current_id(void) {
    percpu_t *p = percpu_try_current();
    return p ? p->cpu_id : 0;
}

void lockdep_set_enabled(bool enabled) {
    __atomic_store_n(&g_lockdep_enabled, enabled, __ATOMIC_RELEASE);
}

void lockdep_reset_cpu(void) {
    percpu_t *p = percpu_try_current();
    if (p) p->lock_depth = 0;
}

void lockdep_on_acquire(u8 rank, const char *name, bool allow_same) {
    if (!__atomic_load_n(&g_lockdep_enabled, __ATOMIC_ACQUIRE)) return;
    if (rank == 0) return;
    percpu_t *p = percpu_try_current();
    if (!p) return;

    u32 depth = p->lock_depth;
    if (depth > 0) {
        u8 top_rank = p->lock_ranks[depth - 1];
        bool ok = allow_same ? (rank >= top_rank) : (rank > top_rank);
        if (!ok) {
            const char *prev_name = p->lock_names[depth - 1];
            u32 cpu = p->cpu_id;
            __atomic_store_n(&g_lockdep_enabled, false, __ATOMIC_RELEASE);
            p->lock_depth = 0;
            kprintf_panic_unlock();
            kprintf_color(0xFFFF3333,
                          "\n[LOCKDEP] VIOLATION on CPU %u: acquiring '%s' (rank %u) while holding '%s' (rank %u) depth=%u ret0=%p\n",
                          cpu, name ? name : "?", (u32)rank,
                          prev_name ? prev_name : "?", (u32)top_rank, depth,
                          __builtin_return_address(0));
            kpanic("LOCKDEP hierarchy inversion");
        }
    }

    if (depth < PERCPU_LOCKDEP_DEPTH) {
        p->lock_ranks[depth] = rank;
        p->lock_names[depth] = name;
        p->lock_depth = depth + 1;
    }
}

void lockdep_on_release(u8 rank, const char *name) {
    (void)name;
    if (rank == 0) return;
    percpu_t *p = percpu_try_current();
    if (!p) return;
    if (!__atomic_load_n(&g_lockdep_enabled, __ATOMIC_ACQUIRE)) return;
    if (p->lock_depth == 0) return;

    /* Fast path: LIFO release */
    u32 top = p->lock_depth - 1;
    if (p->lock_ranks[top] == rank) {
        p->lock_depth = top;
        return;
    }
    /* Out-of-order release (rare, e.g. hand-over-hand): remove matching rank cleanly */
    for (i32 i = (i32)top; i >= 0; i--) {
        if (p->lock_ranks[i] == rank) {
            for (u32 j = (u32)i; j < top; j++) {
                p->lock_ranks[j] = p->lock_ranks[j + 1];
                p->lock_names[j] = p->lock_names[j + 1];
            }
            p->lock_depth = top;
            return;
        }
    }
}
