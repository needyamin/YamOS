/* YamKernel — Per-CPU data accessed via GS_BASE */
#ifndef _CPU_PERCPU_H
#define _CPU_PERCPU_H

#include <nexus/types.h>

struct task;

#define PERCPU_LOCKDEP_DEPTH 16

typedef struct percpu {
    u32 cpu_id;             /* +0  */
    u32 apic_id;            /* +4  */
    struct task *current;   /* +8  */
    struct task *idle;      /* +16 */
    u64 ticks;              /* +24 */
    u64 user_rsp_save;      /* +32  syscall scratch (asm uses gs:[32]) */
    u64 kernel_rsp;         /* +40  syscall kernel stack (asm uses gs:[40]) */
    u64 idle_ticks;         /* +48  ticks spent in idle loop */
    /* Context-switch handoff & preemption control */
    struct task *prev_task; /* +56  outgoing task to release after context_switch */
    bool prev_requeue;      /* +64  whether prev_task should be re-enqueued */
    u8 _pad0[3];
    volatile u32 preempt_count; /* +68  >0 disables voluntary preemption on IRQ */
    u32 lock_depth;         /* +72  lockdep active lock stack depth */
    u32 _pad1;
    u8  lock_ranks[PERCPU_LOCKDEP_DEPTH];
    const char *lock_names[PERCPU_LOCKDEP_DEPTH];
    u64 syscall_resume_rsp; /* legacy offset compat if needed */
    u64 uaccess_fixup_rip;  /* non-zero: #PF during guarded user copy jumps here */
    volatile u8 audit_bypass; /* non-zero only inside Ring-0 audit_flush() */
} percpu_t;

_Static_assert(__builtin_offsetof(percpu_t, user_rsp_save) == 32, "gs:[32] offset");
_Static_assert(__builtin_offsetof(percpu_t, kernel_rsp) == 40, "gs:[40] offset");

void      percpu_init(u32 cpu_id, u32 apic_id);
percpu_t *percpu_get(u32 cpu_id);
percpu_t *percpu_alloc_ap(u32 cpu_id, u32 apic_id);
void      percpu_set_kernel_rsp(u64 rsp);
void      percpu_preempt_inc(void);
void      percpu_preempt_dec(void);
percpu_t *this_cpu(void);
u32       percpu_current_id(void);
bool      percpu_is_ready(void);

/* Lockdep hooks called from spinlock.h when YAM_LOCKDEP is enabled */
void      lockdep_set_enabled(bool enabled);
void      lockdep_on_acquire(u8 rank, const char *name, bool allow_same);
void      lockdep_on_release(u8 rank, const char *name);
void      lockdep_reset_cpu(void);

#endif
