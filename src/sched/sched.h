/* YamKernel — Multi-Queue EEVDF Scheduler
 * Intrusive RB-tree per-CPU runqueues, hierarchical work-stealing, 256+ CPUs */
#ifndef _SCHED_SCHED_H
#define _SCHED_SCHED_H

#include <nexus/types.h>
#include "../kernel/api/syscall.h"
#include "../lib/spinlock.h"
#include "rbtree.h"
#include "../security/seccomp.h"
#include "../nexus/mac.h"
#define YAM_SCHED_CAP_SLOTS 9u

#define SCHED_PRIO_LEVELS 4
#define SCHED_STACK_SIZE  (16 * 1024)
#define MAX_CPUS          1024
#define MAX_NICE          19
#define MIN_NICE          (-20)
#define DEFAULT_NICE      0

/* Task states */
typedef enum {
    TASK_READY,
    TASK_RUNNING,
    TASK_BLOCKED,
    TASK_ZOMBIE,     /* Exited, waiting for parent to reap */
    TASK_STOPPED,    /* Stopped by signal */
    TASK_DEAD
} task_state_t;

/* Signal definitions */
#define SIGKILL  9
#define SIGSTOP  17
#define SIGCONT  18
#define SIGTERM  15
#define SIGCHLD  20
#define SIGINT   2
#define SIGQUIT  3
#define SIGTSTP  22
#define SIGTTIN  21
#define SIGTTOU  23
#define SIGWINCH 28
#define SIG_MAX  32

/* Per-task ABI personality (Phase 6: opt-in Linux translation) */
#define TASK_PERS_NATIVE 0u
#define TASK_PERS_LINUX  1u
#define TASK_GRAPH_NODE_INVALID ((u32)~0u)

/* AI scheduling hints */
#define AI_HINT_NONE      0
#define AI_HINT_BATCH     1   /* Throughput-optimized */
#define AI_HINT_REALTIME  2   /* Latency-sensitive inference */
#define AI_HINT_TRAINING  3   /* Long-running, can be throttled */

struct file;
struct files_struct;
struct mm_struct;
struct cgroup;

typedef struct task {
    u64           rsp;          /* saved kernel stack ptr (must be first) */
    u64           id;
    char          name[24];
    task_state_t  state;
    u8            prio;         /* 0..SCHED_PRIO_LEVELS-1 (0=highest) */
    i8            nice;         /* -20..+19 (lower = higher priority) */
    u32           cpu;          /* Current CPU */
    u64           cpu_affinity; /* Low 64-CPU affinity mask */
    u64           affinity_mask[4]; /* Full 256-CPU affinity bitmask */
    u64           ticks;
    u64           vruntime;     /* EEVDF virtual runtime */
    u64           vslice;       /* EEVDF virtual time slice */
    u64           vdeadline;    /* EEVDF virtual deadline = vruntime + vslice */
    u32           weight;       /* Derived from nice/prio */
    u64           wakeup_tick;
    rb_node_t     rq_node;      /* Intrusive RB-tree node inside runqueue */
    u8            on_rq;        /* 1 if currently linked in a runqueue RB-tree */
    struct task  *pid_hash_next;/* Chained PID hash table bucket link */

    /* Task accounting */
    u64           utime;        /* User-mode ticks */
    u64           stime;        /* System-mode ticks */
    u64           vol_switches; /* Voluntary context switches */
    u64           invol_switches; /* Involuntary context switches */
    u32           slice_ticks;  /* Ticks consumed in current time slice */
    u8            need_resched; /* Timer asked this task to yield soon */
    u8            accounted;    /* Included in total_tasks */
    u8            reap_queued;  /* On deferred dead-task cleanup list */
    u8            cgroup_attached; /* 1 if counted against cgroup pid_current */
    volatile u32  on_cpu;       /* 1 while task's kernel stack is executing on a CPU */
    u64           start_tick;   /* When task was created */
    u64           rss_pages;    /* Resident set size (pages) */

    /* Process hierarchy (intrusive doubly-linked sibling/child lists) */
    struct task  *parent;
    struct task  *children_head;
    struct task  *children_tail;
    struct task  *sibling_prev;
    struct task  *sibling_next;
    u32           child_count;
    i32           exit_code;
    u32           signal_pending;  /* Bitmask of pending signals */

    /* AI scheduling */
    u8            ai_hint;

    /* Entry */
    void        (*entry)(void *);
    void         *arg;
    u8           *stack;
    u8           *fpu_state;
    struct files_struct *files;
    char          cwd[256];
    struct mm_struct *mm;

    /* Cgroup */
    struct cgroup *cgroup;

    /* YamGraph & Credentials / NetNS & YamPods Namespaces */
    u32           graph_node;
    u32           net_ns_id;
    u32           pid_ns_id;
    u64           vpid;
    u32           ipc_ns_id;
    u32           uts_ns_id;
    u32           user_ns_id;
    char          root_dir[256];
    u32           uid;
    u32           gid;
    /* Phase 6: POSIX job control + ABI personality */
    u64           pgid;
    u64           sid;
    u32           personality;
    u64           jit_cap_edge;
    u64           syscall_rip;
    u32           syscall_nr;        /* last syscall number issued (Phase 4 t2 diag) */
    u32           sec_flags;
    u8            cap_enforced;      /* 1 = YamGraph mandatory reference monitor active */
    u8            cap_profile;       /* yam_cap_profile_t */
    u32           cap_cache[YAM_SCHED_CAP_SLOTS];      /* Per-slot cached YAM_PERM_* bitmasks */
    u64           cap_edges[YAM_SCHED_CAP_SLOTS];      /* Per-slot backing YAM_EDGE_CAPABILITY edge IDs */
    u64           cap_epoch;         /* Epoch when cap_cache was last refreshed */

#define TASK_SEC_NO_JIT (1u << 0)

    /* Phase 7 t3: seccomp-lite syscall sandbox policy (inherited on fork/exec) */
    task_seccomp_t seccomp;
    /* One-shot: profile installed on the next child created by sched_spawn */
    u32           spawn_seccomp_profile;
    /* Phase 4: YamGraph MAC security label (BLP/Biba + 64-bit ministry categories) */
    yam_mac_label_t mac_label;

    /* Thread group & POSIX robustness / signals */
    u64           tls_base;      /* FS base for thread-local storage */
    u64           thread_group;  /* 0 = process leader; pid of group leader for threads */
    struct task  *tg_leader;
    struct task  *tg_next;
    struct task  *tg_prev;
    u32           tg_alive_count;
    volatile u8   pending_kill;
    u8            kill_woken;
    u64           robust_list_head;
    usize         robust_list_len;

    /* Signals */
    u64           sig_mask;      /* Blocked signals bitmask */
    void         *sig_handlers[32]; /* User-space signal handler pointers (NULL = default/ignore) */
    yam_sigaction_t sig_actions[32];
    u64           sigaltstack_sp;
    usize         sigaltstack_size;
    u32           sigaltstack_flags;
    u8            on_sigaltstack;

    /* Links */
    struct task  *next;
    struct task  *wait_next;
    struct task  *reap_next;
} task_t;

/* Per-CPU EEVDF run queue */
typedef struct {
    rb_root_cached_t rb_root;   /* Ordered by (vdeadline, id) */
    u32      count;
    u64      min_vruntime;
    u64      load_weight;
    u64      nr_switches;
    u64      last_pick_id;
    spinlock_t lock;
} runqueue_t;

typedef struct {
    u32 detected_cpus;
    u32 schedulable_cpus;
    u32 total_tasks;
    u32 ready_tasks;
    u32 blocked_tasks;
    u32 running_tasks;
    u64 total_switches;
    u64 ticks;
    u64 rq_load[16];
    u32 rq_ready[16];
    u32 x2apic_enabled;
    u32 pcid_enabled;
    u64 lifetime_tasks_created;
    u64 lifetime_processes_forked;
    u64 lifetime_threads_created;
    u64 lifetime_tasks_reaped;
    u64 lifetime_task_objects_freed;
    u64 lifetime_kernel_stacks_freed;
    u64 lifetime_user_pml4s_destroyed;
    u64 lifetime_vma_lists_destroyed;
    u64 lifetime_fd_tables_closed;
    u64 lifetime_graph_nodes_destroyed;
    u64 lifetime_orphans_detached;
    u64 lifetime_detached_tasks_reaped;
} sched_info_t;

/* Public API */
task_t *sched_current(void);
void    sched_unblock(task_t *t);
void    sched_sleep_until(u64 deadline_tick);
void    sched_add_sleep_waiter(task_t *t, u64 deadline_tick);
void    sched_remove_sleep_waiter(task_t *t);
void    sched_park_blocked(bool has_timeout);

void    sched_init(void);
void    sched_init_ap(u32 cpu_id);
void    sched_finish_switch(void);
task_t *sched_spawn(const char *name, void (*entry)(void *), void *arg, u8 prio);
void    sched_yield(void);
void    sched_cpu_idle(void);
void    sched_drain_deferred_reaps(void);
void    sched_maybe_preempt(void);
void    sched_tick(void);
void    sched_install_timer(void);
void    sched_enable(void);
void    sched_start(void) NORETURN;

/* Process management */
task_t *sched_find_task_by_pid(u64 id);
typedef struct {
    u64           pid;
    u64           rss_pages;
    struct cgroup *cgroup;
    i8            nice;
    task_state_t  state;
    char          name[32];
} sched_oom_cand_t;
u32     sched_snapshot_oom_candidates(sched_oom_cand_t *out, u32 max, struct cgroup *cg_filter);
u64     sched_oom_kill_target(u64 pid, struct cgroup *cg_filter);

i64     sys_fork(u64 syscall_resume_rsp);
i64     sched_waitpid(i64 pid, i32 *status, u32 options);
i64     sched_waitid(int idtype, u64 id, yam_waitid_info_t *info, u32 options);
void    task_exit(void);
void    sched_exit_current(i32 code);
void    sched_exit_group(i32 code);
void    sched_record_mm_destroy(bool had_vmas);
i64     sys_kill(u64 pid, u32 sig);
void    sched_kill_task(u64 id);
void    sched_send_signal(u64 id, u32 sig);
int     sched_send_signal_pgrp(u64 pgid, u32 sig);
void    sched_signal_pgrp(u64 pgid, u32 sig);
i64     sched_job_ctl(u32 op, u64 a1, u64 a2);

/* Kernel threads */
task_t *sched_thread_create(const char *name, u64 entry, u64 stack_top, u64 arg, u64 tls_base);

/* Nice / Affinity */
void    sched_set_nice(task_t *t, i8 nice);
void    sched_set_affinity(task_t *t, u64 mask);
u64     sched_get_affinity(task_t *t);

/* AI scheduling hints */
void    sched_set_ai_hint(task_t *t, u8 hint);

/* Statistics */
u64     sched_task_count(void);
void    sched_print_stats(void);
void    sched_get_info(sched_info_t *out);
void    sched_get_balance_stats(u64 *checks, u64 *migrations);
usize   sched_format_procs(char *buf, usize cap);

typedef struct {
    u64  pid;
    u64  ppid;
    u32  uid;
    u32  cpu;
    i8   nice;
    u8   state;      /* task_state_t */
    u8   is_user;
    char name[32];
    u64  rss_pages;
    u64  cpu_ticks;
    u64  start_tick;
} sched_task_snapshot_t;
u32     sched_snapshot_tasks(sched_task_snapshot_t *out, u32 max);

/* ASM */
void    context_switch(u64 *old_rsp, u64 new_rsp);

#endif
