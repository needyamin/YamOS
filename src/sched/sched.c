/* YamKernel — Multi-Queue CFS Scheduler v0.3.0
 * Sorted-array O(log n) pick, per-CPU queues, fork, nice, load balance */
#include "pidfd.h"
#include "sched.h"
#include "cgroup.h"
#include "wait.h"
#include "../cpu/percpu.h"
#include "../cpu/apic.h"
#include "../cpu/idt.h"
#include "../cpu/gdt.h"
#include "../mem/heap.h"
#include "../mem/slab.h"
#include "../mem/vmm.h"
#include "../mem/pmm.h"
#include "../fs/vfs.h"
#include "../lib/spinlock.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"
#include "../cpu/cpuid.h"
#include "../cpu/security.h"
#include "../cpu/smp.h"
#include "../cpu/msr.h"
#include "../cpu/tsc.h"
#include "../drivers/timer/pit.h"
#include "../nexus/graph.h"
#include "../nexus/ns.h"
#include "../kernel/metrics.h"

static kmem_cache_t *task_cache;
extern void task_trampoline(void);
extern void fork_child_trampoline(void);
static u32 fpu_state_size(void);
static u8 *fpu_state_alloc(void);

/* Linux-style nice-to-weight mapping (subset) */
static const u32 nice_to_weight[40] = {
    /* -20 */ 88761, 71755, 56483, 46273, 36291,
    /* -15 */ 29154, 23254, 18705, 14949, 11916,
    /* -10 */ 9548,  7620,  6100,  4904,  3906,
    /*  -5 */ 3121,  2501,  1991,  1586,  1277,
    /*   0 */ 1024,  820,   655,   526,   423,
    /*   5 */ 335,   272,   215,   172,   137,
    /*  10 */ 110,   87,    70,    56,    45,
    /*  15 */ 36,    29,    23,    18,    15,
};

#define NICE_TO_IDX(n) ((n) + 20)
#define SCHED_INTERACTIVE_QUANTUM_TICKS 2
#define SCHED_LATENCY_TICKS 8
#define SCHED_MIN_GRANULARITY_TICKS 1
#define SCHED_MAX_GRANULARITY_TICKS 6
#define SCHED_VRUNTIME_TICK (1024ULL * 1024ULL)
#define SCHED_VSLICE_DEFAULT (4ULL * SCHED_VRUNTIME_TICK)
#define PID_HASH_BUCKETS 1024

/* Dynamically allocated per-CPU run queues (CPU 0 uses static bsp_rq) */
static runqueue_t  g_bsp_rq;
static runqueue_t *g_runqueues[MAX_CPUS];
static task_t     *active_tasks[MAX_CPUS];
static task_t     *g_pid_hash[PID_HASH_BUCKETS];
static task_t     *sleep_head;
static spinlock_t  sleep_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_WQ, "sleep_q");
static u64         next_id = 1;
static volatile u32 sched_enabled = 0;
static u64         total_tasks = 0;
static u64         lifetime_tasks_created = 0;
static u64         lifetime_processes_forked = 0;
static u64         lifetime_threads_created = 0;
static u64         lifetime_tasks_reaped = 0;
static u64         lifetime_task_objects_freed = 0;
static u64         lifetime_kernel_stacks_freed = 0;
static u64         lifetime_user_pml4s_destroyed = 0;
static u64         lifetime_vma_lists_destroyed = 0;
static u64         lifetime_fd_tables_closed = 0;
static u64         lifetime_graph_nodes_destroyed = 0;
static u64         lifetime_orphans_detached = 0;
static u64         lifetime_detached_tasks_reaped = 0;
static task_t     *deferred_reap_head = NULL;
static u64         g_balance_checks = 0;
static u64         g_balance_migrations = 0;
static spinlock_t  deferred_reap_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_TASK_TREE + 5, "deferred_reap");
static spinlock_t  g_task_tree_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_TASK_TREE, "task_tree");

#define TASK_GRAPH_NODE_INVALID ((u32)~0u)

static inline runqueue_t *sched_rq(u32 cpu) {
    if (cpu >= MAX_CPUS) return NULL;
    return g_runqueues[cpu];
}

static inline bool task_allows_cpu(const task_t *t, u32 cpu) {
    if (cpu >= MAX_CPUS) return false;
    if (!t) return true;
    return (t->affinity_mask[cpu >> 6] & (1ULL << (cpu & 63u))) != 0;
}

static void task_set_affinity_u64(task_t *t, u64 mask) {
    if (!t) return;
    t->cpu_affinity = mask;
    t->affinity_mask[0] = mask;
    /* Keep upper words clear when user explicitly sets a 64-bit mask. */
    t->affinity_mask[1] = 0;
    t->affinity_mask[2] = 0;
    t->affinity_mask[3] = 0;
}

static void task_allow_all_cpus(task_t *t) {
    if (!t) return;
    t->cpu_affinity = ~0ULL;
    for (u32 i = 0; i < 4; i++) t->affinity_mask[i] = ~0ULL;
}

static inline u32 pid_hash_bucket(u64 id) {
    return (u32)((id ^ (id >> 10) ^ (id >> 20)) & (PID_HASH_BUCKETS - 1u));
}

static void sched_pid_register_locked(task_t *t) {
    if (!t || t->id == 0) return;
    u32 b = pid_hash_bucket(t->id);
    t->pid_hash_next = g_pid_hash[b];
    g_pid_hash[b] = t;
}

static void sched_pid_unregister_locked(task_t *t) {
    if (!t || t->id == 0) return;
    u32 b = pid_hash_bucket(t->id);
    task_t **pp = &g_pid_hash[b];
    while (*pp) {
        if (*pp == t) {
            *pp = t->pid_hash_next;
            t->pid_hash_next = NULL;
            return;
        }
        pp = &(*pp)->pid_hash_next;
    }
}

static task_t *sched_find_by_pid_locked(u64 id) {
    if (id == 0) return NULL;
    u32 b = pid_hash_bucket(id);
    for (task_t *t = g_pid_hash[b]; t; t = t->pid_hash_next) {
        if (t->id == id) return t;
    }
    return NULL;
}

static bool sched_task_is_active(task_t *t) {
    if (!t) return false;
    if (__atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) != 0) return true;
    u32 ncpus = smp_cpu_count();
    if (ncpus == 0) ncpus = 1;
    if (ncpus > MAX_CPUS) ncpus = MAX_CPUS;
    for (u32 cpu = 0; cpu < ncpus; cpu++) {
        if (__atomic_load_n(&active_tasks[cpu], __ATOMIC_ACQUIRE) == t) return true;
    }
    return false;
}

static bool sched_task_in_runqueue(task_t *t) {
    return t && __atomic_load_n(&t->on_rq, __ATOMIC_ACQUIRE) != 0;
}

static void sched_drop_task_count(task_t *t) {
    if (!t) return;
    if (__atomic_exchange_n(&t->accounted, 0, __ATOMIC_ACQ_REL) == 1) {
        __atomic_fetch_sub(&total_tasks, 1, __ATOMIC_RELAXED);
    }
}

static void sched_queue_deferred_reap(task_t *t) {
    if (!t || t->reap_queued) return;
    t->reap_queued = 1;
    u64 f = spin_lock_irqsave(&deferred_reap_lock);
    t->reap_next = deferred_reap_head;
    deferred_reap_head = t;
    spin_unlock_irqrestore(&deferred_reap_lock, f);
}

static void task_add_child_locked(task_t *parent, task_t *child) {
    if (!parent || !child) return;
    child->parent = parent;
    child->sibling_prev = parent->children_tail;
    child->sibling_next = NULL;
    if (parent->children_tail) parent->children_tail->sibling_next = child;
    else parent->children_head = child;
    parent->children_tail = child;
    parent->child_count++;
}

static void sched_unlink_from_parent_locked(task_t *t) {
    if (!t || !t->parent) return;
    task_t *parent = t->parent;
    if (t->sibling_prev) t->sibling_prev->sibling_next = t->sibling_next;
    else parent->children_head = t->sibling_next;
    if (t->sibling_next) t->sibling_next->sibling_prev = t->sibling_prev;
    else parent->children_tail = t->sibling_prev;
    t->sibling_prev = NULL;
    t->sibling_next = NULL;
    t->parent = NULL;
    if (parent->child_count > 0) parent->child_count--;
}

void sched_record_mm_destroy(bool had_vmas) {
    __atomic_fetch_add(&lifetime_user_pml4s_destroyed, 1, __ATOMIC_RELAXED);
    if (had_vmas) {
        __atomic_fetch_add(&lifetime_vma_lists_destroyed, 1, __ATOMIC_RELAXED);
    }
}

static void sched_destroy_task_resources(task_t *t,
                                         bool destroy_address_space,
                                         bool close_fds,
                                         bool free_object) {
    if (!t) return;

    if (destroy_address_space && t->mm) {
        vmm_mm_put(t->mm);
        t->mm = NULL;
    }

    if (close_fds) {
        if (vfs_task_close_fds(t)) {
            __atomic_fetch_add(&lifetime_fd_tables_closed, 1, __ATOMIC_RELAXED);
        }
    }

    if (t->stack) {
        vmm_free_kernel_stack(t->stack, SCHED_STACK_SIZE);
        t->stack = NULL;
        __atomic_fetch_add(&lifetime_kernel_stacks_freed, 1, __ATOMIC_RELAXED);
    }
    if (t->fpu_state) {
        kfree(t->fpu_state);
        t->fpu_state = NULL;
    }
    if (t->graph_node != TASK_GRAPH_NODE_INVALID && t->graph_node != 0) {
        if (yamgraph_node_destroy(t->graph_node))
            __atomic_fetch_add(&lifetime_graph_nodes_destroyed, 1, __ATOMIC_RELAXED);
        t->graph_node = TASK_GRAPH_NODE_INVALID;
    }

    if (free_object && t->cgroup_attached && t->cgroup) {
        cgroup_on_exit_detach(t->cgroup);
        t->cgroup_attached = 0;
    }

    if (free_object && task_cache) {
        __atomic_fetch_add(&lifetime_task_objects_freed, 1, __ATOMIC_RELAXED);
        kmem_cache_free(task_cache, t);
    }
}

static void sched_tg_init_singleton(task_t *t) {
    if (!t) return;
    t->tg_leader = t;
    t->tg_next = t;
    t->tg_prev = t;
    t->tg_alive_count = 1;
    t->pending_kill = 0;
    t->kill_woken = 0;
}

static void sched_tg_link_locked(task_t *leader, task_t *child) {
    if (!leader || !child) return;
    if (!leader->tg_next) sched_tg_init_singleton(leader);
    child->tg_leader = leader;
    child->tg_prev = leader->tg_prev;
    child->tg_next = leader;
    leader->tg_prev->tg_next = child;
    leader->tg_prev = child;
    leader->tg_alive_count++;
}

static void sched_tg_unlink_locked(task_t *t) {
    if (!t) return;
    if (!t->tg_next || t->tg_next == t) {
        t->tg_leader = NULL;
        t->tg_next = NULL;
        t->tg_prev = NULL;
        return;
    }
    task_t *leader = t->tg_leader;
    t->tg_prev->tg_next = t->tg_next;
    t->tg_next->tg_prev = t->tg_prev;
    if (leader && leader->tg_alive_count > 0) leader->tg_alive_count--;
    if (leader == t) {
        task_t *nl = t->tg_next;
        nl->tg_alive_count = t->tg_alive_count;
        task_t *it = nl;
        do {
            it->tg_leader = nl;
            it = it->tg_next;
        } while (it && it != nl);
    }
    t->tg_leader = NULL;
    t->tg_next = NULL;
    t->tg_prev = NULL;
}

static void sched_reap_detached_dead_task(task_t *t, const char *reason) {
    if (!t || t == this_cpu()->current || sched_task_is_active(t) ||
        sched_task_in_runqueue(t)) {
        sched_queue_deferred_reap(t);
        return;
    }

    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    sched_unlink_from_parent_locked(t);
    sched_tg_unlink_locked(t);
    sched_pid_unregister_locked(t);
    spin_unlock_irqrestore(&g_task_tree_lock, tf);

    sched_drop_task_count(t);
    t->state = TASK_DEAD;
    t->reap_queued = 0;
    t->reap_next = NULL;
    __atomic_fetch_add(&lifetime_tasks_reaped, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&lifetime_detached_tasks_reaped, 1, __ATOMIC_RELAXED);
    if (t->id < 24) {
        kprintf("[SCHED] cleanup dead task pid=%lu reason=%s\n",
                t->id, reason ? reason : "deferred");
    }
    sched_destroy_task_resources(t, t->mm != NULL, true, true);
}

static void sched_reap_deferred_dead_tasks(void) {
    task_t *list = NULL;
    u64 f = spin_lock_irqsave(&deferred_reap_lock);
    list = deferred_reap_head;
    deferred_reap_head = NULL;
    spin_unlock_irqrestore(&deferred_reap_lock, f);

    while (list) {
        task_t *next = list->reap_next;
        list->reap_next = NULL;
        list->reap_queued = 0;
        if (list == this_cpu()->current || sched_task_is_active(list)) {
            sched_queue_deferred_reap(list);
        } else {
            sched_reap_detached_dead_task(list, "deferred");
        }
        list = next;
    }
}

static void sched_orphan_children_locked(task_t *parent) {
    if (!parent || !parent->children_head) return;

    task_t *child = parent->children_head;
    while (child) {
        task_t *next = child->sibling_next;
        child->parent = NULL;
        child->sibling_prev = NULL;
        child->sibling_next = NULL;
        __atomic_fetch_add(&lifetime_orphans_detached, 1, __ATOMIC_RELAXED);
        if (child->state == TASK_ZOMBIE || child->state == TASK_DEAD) {
            child->state = TASK_DEAD;
            sched_drop_task_count(child);
            sched_queue_deferred_reap(child);
        }
        child = next;
    }
    parent->children_head = NULL;
    parent->children_tail = NULL;
    parent->child_count = 0;
}

/* ---- Intrusive RB-Tree EEVDF run queue (O(log n) insert/erase, O(1) pick) ---- */

static inline u64 task_compute_vslice(const task_t *t) {
    u64 w = (t && t->weight) ? t->weight : 1024ULL;
    u64 s = (4ULL * SCHED_VRUNTIME_TICK * 1024ULL) / w;
    return s ? s : 1ULL;
}

static inline bool eevdf_less(const task_t *a, const task_t *b) {
    if (a->vdeadline != b->vdeadline) return a->vdeadline < b->vdeadline;
    return a->id < b->id;
}

static void rq_insert(runqueue_t *rq, task_t *t) {
    if (!rq || !t) return;
    if (t->on_rq) return;

    t->state = TASK_READY;
    if (t->vruntime < rq->min_vruntime && rq->count > 0) {
        /* Clamp behind-min sleepers cleanly so they don't monopolize forever. */
        u64 lag = rq->min_vruntime - t->vruntime;
        u64 max_lag = 2ULL * task_compute_vslice(t);
        if (lag > max_lag) t->vruntime = rq->min_vruntime - max_lag;
    }
    t->vslice = task_compute_vslice(t);
    t->vdeadline = t->vruntime + t->vslice;

    rb_node_t **link = &rq->rb_root.rb_root.rb_node;
    rb_node_t *parent = NULL;
    bool leftmost = true;

    while (*link) {
        parent = *link;
        task_t *entry = rb_entry(parent, task_t, rq_node);
        if (eevdf_less(t, entry)) {
            link = &parent->rb_left;
        } else {
            link = &parent->rb_right;
            leftmost = false;
        }
    }

    rb_link_node(&t->rq_node, parent, link);
    rb_insert_color_cached(&t->rq_node, &rq->rb_root, leftmost);
    __atomic_store_n(&t->on_rq, 1, __ATOMIC_RELEASE);

    u32 new_cnt = rq->count + 1;
    __atomic_store_n(&rq->count, new_cnt, __ATOMIC_RELEASE);
    rq->load_weight += t->weight ? t->weight : 1;

    if (new_cnt == 1 || t->vruntime < rq->min_vruntime)
        rq->min_vruntime = t->vruntime;
}

static void rq_remove_task(runqueue_t *rq, task_t *t) {
    if (!rq || !t || !t->on_rq) return;
    rb_erase_cached(&t->rq_node, &rq->rb_root);
    __atomic_store_n(&t->on_rq, 0, __ATOMIC_RELEASE);

    if (rq->count > 0) {
        __atomic_store_n(&rq->count, rq->count - 1, __ATOMIC_RELEASE);
    }
    u64 w = t->weight ? t->weight : 1;
    if (rq->load_weight >= w) rq->load_weight -= w;
    else rq->load_weight = 0;

    rb_node_t *first = rb_first_cached(&rq->rb_root);
    rq->min_vruntime = first ? rb_entry(first, task_t, rq_node)->vruntime : 0;
}

static task_t *rq_pick_next(runqueue_t *rq) {
    rb_node_t *first = rb_first_cached(&rq->rb_root);
    if (!first) return NULL;

    task_t *best = rb_entry(first, task_t, rq_node);
    rb_node_t *n = first;
    for (u32 probe = 0; probe < 8 && n; probe++) {
        task_t *cand = rb_entry(n, task_t, rq_node);
        if (cand->vruntime <= rq->min_vruntime + cand->vslice * 2ULL) {
            best = cand;
            break;
        }
        n = rb_next(n);
    }

    rq_remove_task(rq, best);
    rq->nr_switches++;
    rq->last_pick_id = best->id;
    return best;
}

/* ---- Public API ---- */

task_t *sched_current(void) { return this_cpu()->current; }
u64 sched_task_count(void) { return __atomic_load_n(&total_tasks, __ATOMIC_RELAXED); }

static u32 weight_for_nice(i8 nice) {
    int idx = NICE_TO_IDX(nice);
    if (idx < 0) idx = 0;
    if (idx >= 40) idx = 39;
    return nice_to_weight[idx];
}

static u32 sched_effective_slice_ticks(runqueue_t *rq, task_t *t) {
    u32 runnable = (rq ? __atomic_load_n(&rq->count, __ATOMIC_RELAXED) : 0) + 1;
    if (runnable == 0) runnable = 1;

    u32 base = SCHED_LATENCY_TICKS / runnable;
    if (base < SCHED_MIN_GRANULARITY_TICKS) base = SCHED_MIN_GRANULARITY_TICKS;
    if (base > SCHED_MAX_GRANULARITY_TICKS) base = SCHED_MAX_GRANULARITY_TICKS;

    if (t && t->nice < 0 && base < SCHED_MAX_GRANULARITY_TICKS) base++;
    if (t && t->nice > 5 && base > SCHED_MIN_GRANULARITY_TICKS) base--;
    if (t && t->ai_hint == AI_HINT_REALTIME && base < SCHED_MAX_GRANULARITY_TICKS) base++;
    if (t && t->ai_hint == AI_HINT_BATCH && base > SCHED_MIN_GRANULARITY_TICKS) base--;
    return base;
}

static u32 sched_pick_cpu_for_task(task_t *t, bool wakeup_hint) {
    u32 sched_cpus = smp_sched_cpu_count();
    if (sched_cpus == 0) sched_cpus = 1;
    if (sched_cpus > MAX_CPUS) sched_cpus = MAX_CPUS;

    /* Consolidate timer/I/O wakeups onto CPU 0 when idle so AP vCPUs stay in
     * NO_HZ C-state (<1 timer IRQ/s); spread new spawns/forks across all CPUs. */
    u32 start = wakeup_hint ? 0u : (t ? (t->cpu % sched_cpus) : 0u);
    u32 best_cpu = 0;
    u32 best_score = 0xFFFFFFFFu;
    bool found = false;

    for (u32 step = 0; step < sched_cpus; step++) {
        u32 cpu = (start + step) % sched_cpus;
        runqueue_t *rq = sched_rq(cpu);
        if (!rq || !task_allows_cpu(t, cpu)) continue;

        u32 qcnt = __atomic_load_n(&rq->count, __ATOMIC_RELAXED);
        percpu_t *tpc = percpu_get(cpu);
        task_t *act = __atomic_load_n(&active_tasks[cpu], __ATOMIC_ACQUIRE);
        bool is_idle = (!tpc || !act || act == tpc->idle);
        u32 score = qcnt * 2u + (is_idle ? 0u : 1u);

        if (!found || score < best_score) {
            best_score = score;
            best_cpu = cpu;
            found = true;
            if (score == 0) break;
        }
    }
    return best_cpu;
}

static void sched_wake_cpu_if_idle(u32 target_cpu) {
    if (!__atomic_load_n(&sched_enabled, __ATOMIC_ACQUIRE) || !apic_active()) return;
    if (target_cpu == percpu_current_id()) return;
    percpu_t *tpc = percpu_get(target_cpu);
    if (!tpc) return;
    task_t *act = __atomic_load_n(&active_tasks[target_cpu], __ATOMIC_ACQUIRE);
    if (!act || act == tpc->idle) {
        apic_send_ipi(tpc->apic_id, APIC_VEC_RESCHED);
    }
}

static void sched_enqueue_task(task_t *t, bool wakeup_hint) {
    u32 target_cpu = sched_pick_cpu_for_task(t, wakeup_hint);
    t->cpu = target_cpu;
    runqueue_t *rq = sched_rq(target_cpu);
    if (!rq) rq = &g_bsp_rq;

    u64 f = spin_lock_irqsave(&rq->lock);
    if (!wakeup_hint) {
        t->vruntime = rq->min_vruntime;
    }
    rq_insert(rq, t);
    spin_unlock_irqrestore(&rq->lock, f);

    sched_wake_cpu_if_idle(target_cpu);
}

task_t *sched_spawn(const char *name, void (*entry)(void *), void *arg, u8 prio) {
    if (!task_cache)
        task_cache = kmem_cache_create("task_t", sizeof(task_t), 16);
    task_t *t = (task_t *)kmem_cache_alloc(task_cache);
    if (!t) return NULL;

    memset(t, 0, sizeof(*t));
    mac_default_system_label(&t->mac_label);
    t->graph_node = TASK_GRAPH_NODE_INVALID;
    t->id = __atomic_fetch_add(&next_id, 1, __ATOMIC_RELAXED);
    t->prio = (prio < SCHED_PRIO_LEVELS) ? prio : SCHED_PRIO_LEVELS - 1;
    t->nice = DEFAULT_NICE;
    t->weight = weight_for_nice(t->nice);
    task_allow_all_cpus(t);
    t->entry = entry; t->arg = arg;
    t->parent = sched_current();
    t->child_count = 0;
    t->exit_code = 0;
    t->signal_pending = 0;
    t->ai_hint = AI_HINT_NONE;
    t->utime = t->stime = 0;
    t->vol_switches = t->invol_switches = 0;
    t->slice_ticks = 0;
    t->need_resched = 0;
    t->start_tick = pit_get_ticks();
    t->rss_pages = 0;
    t->mm = NULL;
    t->cgroup = (t->parent && t->parent->cgroup) ? t->parent->cgroup : cgroup_root();
    t->cgroup_attached = 0;
    if (t->cgroup && !cgroup_on_fork_attach(t->cgroup)) {
        kmem_cache_free(task_cache, t);
        return NULL;
    }
    if (t->cgroup) t->cgroup_attached = 1;
    t->net_ns_id = t->parent ? t->parent->net_ns_id : 0u;
    t->pid_ns_id = t->parent ? t->parent->pid_ns_id : 0u;
    t->vpid = (t->pid_ns_id > 0) ? yam_ns_alloc_vpid(t->pid_ns_id) : 0ULL;
    t->ipc_ns_id = t->parent ? t->parent->ipc_ns_id : 0u;
    t->uts_ns_id = t->parent ? t->parent->uts_ns_id : 0u;
    t->user_ns_id = t->parent ? t->parent->user_ns_id : 0u;
    if (t->parent && t->parent->root_dir[0]) {
        strncpy(t->root_dir, t->parent->root_dir, sizeof(t->root_dir) - 1);
    } else {
        strncpy(t->root_dir, "/", sizeof(t->root_dir) - 1);
    }
    t->uid = t->parent ? t->parent->uid : 0u;
    t->gid = t->parent ? t->parent->gid : 0u;
    t->pgid = (t->parent && t->parent->pgid) ? t->parent->pgid : t->id;
    t->sid = (t->parent && t->parent->sid) ? t->parent->sid : t->id;
    t->personality = t->parent ? t->parent->personality : TASK_PERS_NATIVE;
    u32 child_sec_profile = 0;
    if (t->parent) {
        t->seccomp = t->parent->seccomp;
        child_sec_profile = t->parent->spawn_seccomp_profile;
        t->parent->spawn_seccomp_profile = 0;
    }
    t->sigaltstack_flags = 2; /* SS_DISABLE */
    sched_tg_init_singleton(t);
    memset(t->name, 0, sizeof(t->name));
    for (u32 i = 0; i < sizeof(t->name) - 1 && name[i]; i++) t->name[i] = name[i];
    if (t->parent && t->parent->cwd[0]) {
        strncpy(t->cwd, t->parent->cwd, sizeof(t->cwd) - 1);
    } else {
        strncpy(t->cwd, "/", sizeof(t->cwd) - 1);
    }
    t->graph_node = yamgraph_node_create(YAM_NODE_TASK, t->name, t);
    if (child_sec_profile) {
        (void)seccomp_apply_profile_to(t, child_sec_profile, 0);
    }
    if (t->graph_node == TASK_GRAPH_NODE_INVALID) {
        sched_destroy_task_resources(t, false, false, true);
        return NULL;
    }

    t->stack = (u8 *)vmm_alloc_kernel_stack(SCHED_STACK_SIZE);
    if (!t->stack) {
        sched_destroy_task_resources(t, false, false, true);
        return NULL;
    }

    t->fpu_state = fpu_state_alloc();
    if (!t->fpu_state) {
        sched_destroy_task_resources(t, false, false, true);
        return NULL;
    }

    /* Stack frame for context_switch + task_trampoline (IF=0 across switch; task_trampoline does sti) */
    u64 *sp = (u64 *)(t->stack + SCHED_STACK_SIZE);
    *--sp = (u64)entry;
    *--sp = (u64)arg;
    *--sp = (u64)task_trampoline;
    *--sp = 0;  /* rbp */
    *--sp = 0;  /* rbx */
    *--sp = 0;  /* r12 */
    *--sp = 0;  /* r13 */
    *--sp = 0;  /* r14 */
    *--sp = 0;  /* r15 */
    *--sp = 0x002;  /* RFLAGS (IF=0 so sched_finish_switch runs unpreempted) */
    t->rsp = (u64)sp;

    /* Add to parent's children + register PID */
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    sched_pid_register_locked(t);
    if (t->parent) {
        task_add_child_locked(t->parent, t);
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);

    sched_enqueue_task(t, false);

    __atomic_fetch_add(&total_tasks, 1, __ATOMIC_RELAXED);
    t->accounted = 1;
    __atomic_fetch_add(&lifetime_tasks_created, 1, __ATOMIC_RELAXED);
    if (t->id < 24) {
        runqueue_t *rq = sched_rq(t->cpu);
        kprintf("[SCHED] spawn '%s' id=%lu cpu=%u nice=%d w=%u rq_ready=%u rq_load=%lu\n",
                t->name, t->id, t->cpu, t->nice, t->weight,
                rq ? rq->count : 0, rq ? rq->load_weight : 0);
    }
    return t;
}

void task_exit(void) {
    sched_exit_current(0);
    for (;;) {
        sched_yield();
        __asm__ volatile("hlt");
    }
}

void sched_exit_current(i32 code) {
    task_t *cur = sched_current();
    if (!cur) return;
    sched_remove_sleep_waiter(cur);
    futex_exit_robust_list(cur);
    if (vfs_task_close_fds(cur)) {
        __atomic_fetch_add(&lifetime_fd_tables_closed, 1, __ATOMIC_RELAXED);
    }
    cur->exit_code = code;
    /* Phase 6: wake pidfd pollers before the PID can be recycled. */
    pidfd_notify_exit(cur->id, code);

    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    sched_orphan_children_locked(cur);
    task_t *parent = cur->parent;
    cur->state = parent ? TASK_ZOMBIE : TASK_DEAD;
    spin_unlock_irqrestore(&g_task_tree_lock, tf);

    if (!parent) {
        sched_drop_task_count(cur);
        sched_queue_deferred_reap(cur);
    }
}

void sched_exit_group(i32 code) {
    task_t *cur = sched_current();
    if (!cur) return;

    for (;;) {
        task_t *to_wake[64];
        u32 nw = 0;

        u64 tf = spin_lock_irqsave(&g_task_tree_lock);
        task_t *leader = cur->tg_leader ? cur->tg_leader : cur;
        task_t *it = leader;
        if (it) {
            do {
                if (it != cur) {
                    __atomic_store_n(&it->pending_kill, 1, __ATOMIC_RELEASE);
                    __atomic_fetch_or(&it->signal_pending, (1u << SIGKILL), __ATOMIC_ACQ_REL);
                    it->need_resched = 1;
                    if (!it->kill_woken && nw < 64 &&
                        (it->state == TASK_BLOCKED || it->state == TASK_STOPPED)) {
                        it->kill_woken = 1;
                        to_wake[nw++] = it;
                    }
                }
                it = it->tg_next;
            } while (it && it != leader);
        }
        spin_unlock_irqrestore(&g_task_tree_lock, tf);

        for (u32 i = 0; i < nw; i++) {
            sched_unblock(to_wake[i]);
        }
        if (nw < 64) break;
    }

    sched_exit_current(code);
}

void sched_kill_task(u64 id) {
    if (id == 0 || id == 1 || id == 2) return; /* don't kill init tasks */
    task_t *to_wake[64];
    u32 nw = 0;
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    task_t *t = sched_find_by_pid_locked(id);
    if (t) {
        task_t *leader = t->tg_leader ? t->tg_leader : t;
        task_t *it = leader;
        do {
            if (it->id > 2 && it->state != TASK_DEAD && it->state != TASK_ZOMBIE) {
                __atomic_store_n(&it->pending_kill, 1, __ATOMIC_RELEASE);
                __atomic_fetch_or(&it->signal_pending, (1u << SIGKILL), __ATOMIC_ACQ_REL);
                it->need_resched = 1;
                if (!it->kill_woken && nw < 64 &&
                    (it->state == TASK_BLOCKED || it->state == TASK_STOPPED)) {
                    it->kill_woken = 1;
                    to_wake[nw++] = it;
                }
            }
            it = it->tg_next;
        } while (it && it != leader);
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    for (u32 i = 0; i < nw; i++) {
        if (__atomic_load_n(&to_wake[i]->state, __ATOMIC_ACQUIRE) == TASK_BLOCKED) {
            sched_remove_sleep_waiter(to_wake[i]);
        }
        sched_unblock(to_wake[i]);
    }
}

/* Phase 4 t4: queue a non-fatal signal (e.g. SIGTERM) for graceful shutdown. */
void sched_send_signal(u64 id, u32 sig) {
    if (id == 0 || id == 1 || id == 2) return;
    if (sig == 0 || sig >= 32) return;
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    task_t *t = sched_find_by_pid_locked(id);
    if (t) {
        if (sig == SIGCONT) {
            __atomic_fetch_and(&t->signal_pending,
                               ~((1u << SIGSTOP) | (1u << SIGTSTP)),
                               __ATOMIC_ACQ_REL);
        }
        __atomic_fetch_or(&t->signal_pending, (1u << sig), __ATOMIC_ACQ_REL);
        t->need_resched = 1;
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    if (!t) return;
    task_state_t st = __atomic_load_n(&t->state, __ATOMIC_ACQUIRE);
    if (st == TASK_STOPPED && (sig == SIGCONT || sig == SIGKILL)) {
        sched_unblock(t);
    } else if (st == TASK_BLOCKED) {
        sched_remove_sleep_waiter(t);
        sched_unblock(t);
    }
}

int sched_send_signal_pgrp(u64 pgid, u32 sig) {
    if (pgid == 0 || sig >= SIG_MAX) return -1;
    int sent = 0;
    task_t *to_wake[64];
    u32 nw = 0;
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    for (u32 b = 0; b < PID_HASH_BUCKETS; b++) {
        for (task_t *t = g_pid_hash[b]; t; t = t->pid_hash_next) {
            if (t->pgid != pgid) continue;
            if (t->state == TASK_DEAD || t->state == TASK_ZOMBIE) continue;
            __atomic_fetch_or(&t->signal_pending, (1u << sig), __ATOMIC_ACQ_REL);
            t->need_resched = 1;
            bool wake = (sig == SIGCONT || sig == SIGKILL || sig == SIGSTOP ||
                         sig == SIGTSTP || t->sig_handlers[sig] != NULL);
            if (t->state == TASK_STOPPED && sig == SIGCONT) {
                if (nw < 64) to_wake[nw++] = t;
                else sched_unblock(t);
            } else if (t->state == TASK_BLOCKED && wake) {
                if (nw < 64) to_wake[nw++] = t;
                else sched_unblock(t);
            }
            sent++;
        }
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    for (u32 i = 0; i < nw; i++) sched_unblock(to_wake[i]);
    return sent;
}

void sched_signal_pgrp(u64 pgid, u32 sig) {
    (void)sched_send_signal_pgrp(pgid, sig);
}

/* Phase 6: job control syscall backend (setpgid/getpgrp/setsid/getsid). */
i64 sched_job_ctl(u32 op, u64 a1, u64 a2) {
    task_t *cur = sched_current();
    if (!cur) return -1;
    if (op == YAM_JOB_GETPGRP) {
        return (i64)(cur->pgid ? cur->pgid : cur->id);
    }
    if (op == YAM_JOB_GETSID) {
        return (i64)(cur->sid ? cur->sid : cur->id);
    }
    if (op == YAM_JOB_SETSID) {
        if (cur->pgid == cur->id) return -1; /* already group leader */
        cur->sid = cur->id;
        cur->pgid = cur->id;
        return (i64)cur->id;
    }
    if (op == YAM_JOB_SETPGID || op == YAM_JOB_SETPGID_TASK) {
        u64 pid = (op == YAM_JOB_SETPGID_TASK) ? a1 : (a1 ? a1 : cur->id);
        u64 pgid = (op == YAM_JOB_SETPGID_TASK) ? a2 : (a2 ? a2 : pid);
        u64 tf = spin_lock_irqsave(&g_task_tree_lock);
        task_t *t = sched_find_by_pid_locked(pid);
        if (!t) { spin_unlock_irqrestore(&g_task_tree_lock, tf); return -3; }
        if (t != cur && t->parent != cur) { spin_unlock_irqrestore(&g_task_tree_lock, tf); return -1; }
        if (pgid == 0) pgid = t->id;
        t->pgid = pgid;
        spin_unlock_irqrestore(&g_task_tree_lock, tf);
        return 0;
    }
    return -22;
}

task_t *sched_find_task_by_pid(u64 id) {
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    task_t *t = sched_find_by_pid_locked(id);
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    return t;
}

u32 sched_snapshot_oom_candidates(sched_oom_cand_t *out, u32 max, struct cgroup *cg_filter) {
    if (!out || max == 0) return 0;
    u32 count = 0;
    cgroup_t *root_cg = cgroup_root();
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    for (u32 b = 0; b < PID_HASH_BUCKETS && count < max; b++) {
        for (task_t *t = g_pid_hash[b]; t && count < max; t = t->pid_hash_next) {
            if (t->id <= 2) continue; /* Protect idle/init/system daemons */
            if (t->state == TASK_DEAD || t->state == TASK_ZOMBIE) continue;
            if (t->pending_kill) continue;
            cgroup_t *tcg = t->cgroup ? t->cgroup : root_cg;
            if (cg_filter && tcg != cg_filter) continue;
            u64 rss = __atomic_load_n(&t->rss_pages, __ATOMIC_RELAXED);
            if (t->mm) {
                u64 mr = __atomic_load_n(&t->mm->rss_pages, __ATOMIC_RELAXED);
                if (mr > rss) rss = mr;
            }
            out[count].pid = t->id;
            out[count].rss_pages = rss;
            out[count].cgroup = tcg;
            out[count].nice = t->nice;
            out[count].state = t->state;
            memset(out[count].name, 0, sizeof(out[count].name));
            for (u32 i = 0; i < sizeof(out[count].name) - 1 && t->name[i]; i++)
                out[count].name[i] = t->name[i];
            count++;
        }
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    return count;
}

u64 sched_oom_kill_target(u64 pid, struct cgroup *cg_filter) {
    if (pid <= 2) return 0;
    task_t *to_wake[64];
    u32 nw = 0;
    u64 killed = 0;
    cgroup_t *root_cg = cgroup_root();

    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    task_t *target = sched_find_by_pid_locked(pid);
    if (target && target->state != TASK_DEAD && target->state != TASK_ZOMBIE) {
        cgroup_t *tcg = target->cgroup ? target->cgroup : root_cg;
        if (!cg_filter || tcg == cg_filter) {
            task_t *leader = target->tg_leader ? target->tg_leader : target;
            task_t *it = leader;
            do {
                if (it->id > 2 && it->state != TASK_DEAD && it->state != TASK_ZOMBIE) {
                    __atomic_store_n(&it->pending_kill, 1, __ATOMIC_RELEASE);
                    __atomic_fetch_or(&it->signal_pending, (1u << SIGKILL), __ATOMIC_ACQ_REL);
                    it->need_resched = 1;
                    if (!it->kill_woken && nw < 64 &&
                        (it->state == TASK_BLOCKED || it->state == TASK_STOPPED)) {
                        it->kill_woken = 1;
                        to_wake[nw++] = it;
                    }
                    killed++;
                }
                it = it->tg_next;
            } while (it && it != leader);
        }
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);

    for (u32 i = 0; i < nw; i++) {
        sched_unblock(to_wake[i]);
    }
    return killed;
}

static void rq_init_one(runqueue_t *rq) {
    memset(rq, 0, sizeof(*rq));
    rq->rb_root = (rb_root_cached_t)RB_ROOT_CACHED_INIT;
    spin_init_ranked(&rq->lock, LOCK_RANK_RQ, "runqueue");
}

void sched_init(void) {
    /* Initialize dynamic per-CPU run queues */
    rq_init_one(&g_bsp_rq);
    g_runqueues[0] = &g_bsp_rq;
    u32 cpus = smp_cpu_count();
    if (cpus == 0) cpus = 1;
    if (cpus > MAX_CPUS) cpus = MAX_CPUS;
    for (u32 i = 1; i < cpus; i++) {
        runqueue_t *rq = (runqueue_t *)kmalloc(sizeof(runqueue_t));
        if (rq) {
            rq_init_one(rq);
            g_runqueues[i] = rq;
        }
    }

    task_t *boot = (task_t *)kmalloc(sizeof(task_t));
    if (!boot) { kprintf("[SCHED] FATAL: kmalloc failed for boot task!\n"); return; }
    memset(boot, 0, sizeof(*boot));
    boot->id     = 0;
    boot->prio   = SCHED_PRIO_LEVELS - 1;
    boot->nice   = DEFAULT_NICE;
    boot->weight = weight_for_nice(DEFAULT_NICE);
    boot->state  = TASK_RUNNING;
    boot->on_cpu = 1;
    task_allow_all_cpus(boot);
    boot->name[0] = 'b'; boot->name[1] = 's'; boot->name[2] = 'p';
    strncpy(boot->cwd, "/", sizeof(boot->cwd) - 1);
    boot->mm = NULL;
    sched_tg_init_singleton(boot);

    boot->fpu_state = fpu_state_alloc();

    this_cpu()->current = boot;
    this_cpu()->idle    = boot;
    active_tasks[0]     = boot;
    __atomic_store_n(&total_tasks, 1, __ATOMIC_RELEASE);
    boot->accounted = 1;
    __atomic_store_n(&lifetime_tasks_created, 1, __ATOMIC_RELEASE);

    kprintf_color(0xFF00FF88, "[SCHED] Multi-Queue EEVDF RB-tree ready (%u CPUs, nice %d..%d)\n",
                  cpus, MIN_NICE, MAX_NICE);
}

void sched_init_ap(u32 cpu_id) {
    if (cpu_id == 0 || cpu_id >= MAX_CPUS) return;
    if (!g_runqueues[cpu_id]) {
        runqueue_t *rq = (runqueue_t *)kmalloc(sizeof(runqueue_t));
        if (rq) {
            rq_init_one(rq);
            g_runqueues[cpu_id] = rq;
        }
    }
    task_t *idle = (task_t *)kmalloc(sizeof(task_t));
    if (!idle) return;
    memset(idle, 0, sizeof(*idle));
    idle->id = 0;
    idle->cpu = cpu_id;
    idle->prio = SCHED_PRIO_LEVELS - 1;
    idle->nice = DEFAULT_NICE;
    idle->weight = weight_for_nice(DEFAULT_NICE);
    idle->state = TASK_RUNNING;
    idle->on_cpu = 1;
    task_set_affinity_u64(idle, (cpu_id < 64) ? (1ULL << cpu_id) : 0);
    idle->affinity_mask[cpu_id >> 6] = (1ULL << (cpu_id & 63u));
    ksnprintf(idle->name, sizeof(idle->name), "idle%u", cpu_id);
    strncpy(idle->cwd, "/", sizeof(idle->cwd) - 1);

    idle->fpu_state = fpu_state_alloc();

    percpu_t *pc = this_cpu();
    pc->current = idle;
    pc->idle    = idle;
    __atomic_store_n(&active_tasks[cpu_id], idle, __ATOMIC_RELEASE);
}

static u32 fpu_state_size(void) {
    u32 sz = cpuid_get_info()->xsave_size;
    if (sz < 512) sz = 512;
    return (sz + 63u) & ~63u;
}

static void fpu_state_init_defaults(u8 *state, u32 sz) {
    if (!state || sz < 512) return;
    memset(state, 0, sz);
    /* Architectural reset defaults: FCW=0x037F (mask x87 exceptions), MXCSR=0x1F80 (mask SIMD) */
    *(u16 *)(state + 0)  = 0x037Fu;
    *(u32 *)(state + 24) = 0x1F80u;
    *(u32 *)(state + 28) = 0xFFFFu;
    if (cpuid_get_info()->has_xsave && sz >= 576) {
        /* XSTATE_BV = 0x3 (x87 + SSE initialized to clean architectural defaults) */
        *(u64 *)(state + 512) = 0x3ULL;
    }
}

/* Always allocate 64-byte aligned buffers: xsave64/xrstor64 #GP on <64-byte alignment */
static u8 *fpu_state_alloc(void) {
    u32 sz = fpu_state_size();
    u8 *buf = (u8 *)kmemalign(64, sz);
    if (buf) fpu_state_init_defaults(buf, sz);
    return buf;
}

extern void fpu_xsave64(void *buf, u32 lo, u32 hi);
extern void fpu_xsaveopt64(void *buf, u32 lo, u32 hi);
extern void fpu_xrstor64(const void *buf, u32 lo, u32 hi);
extern void fpu_fxsave64(void *buf);
extern void fpu_fxrstor64(const void *buf);

/* FPU Save/Restore — guards xgetbv behind has_xsave check */
static inline void fpu_save(u8 *state) {
    if (!state) return;
    const cpuid_info_t *ci = cpuid_get_info();
    if (ci->has_xsave) {
        u32 lo, hi;
        __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
        if (ci->has_xsaveopt) fpu_xsaveopt64(state, lo, hi);
        else fpu_xsave64(state, lo, hi);
    } else if (ci->has_fxsr) {
        fpu_fxsave64(state);
    }
}

static inline void fpu_restore(u8 *state) {
    if (!state) return;
    const cpuid_info_t *ci = cpuid_get_info();
    if (ci->has_xsave) {
        u32 lo, hi;
        __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
        fpu_xrstor64(state, lo, hi);
    } else if (ci->has_fxsr) {
        fpu_fxrstor64(state);
    }
}

void sched_finish_switch(void) {
    percpu_t *pc = this_cpu();
    task_t *prev = pc->prev_task;
    bool requeue = pc->prev_requeue;
    pc->prev_task = NULL;
    pc->prev_requeue = false;
    if (!prev) return;

    if (requeue) {
        u32 target_cpu = prev->cpu;
        runqueue_t *rq = sched_rq(target_cpu);
        if (!rq) { target_cpu = pc->cpu_id; rq = sched_rq(target_cpu); }
        if (!rq) rq = &g_bsp_rq;
        u64 f = spin_lock_irqsave(&rq->lock);
        __atomic_store_n(&prev->on_cpu, 0, __ATOMIC_RELEASE);
        if (prev->state == TASK_RUNNING || prev->state == TASK_READY) {
            prev->state = TASK_READY;
            rq_insert(rq, prev);
        }
        spin_unlock_irqrestore(&rq->lock, f);
    } else {
        __atomic_store_n(&prev->on_cpu, 0, __ATOMIC_RELEASE);
    }
}

static void switch_to(task_t *next, bool requeue_cur) {
    percpu_t *pc = this_cpu();
    task_t   *cur = pc->current;
    if (!next || next == cur) {
        if (next == cur && cur) {
            __atomic_store_n(&cur->state, TASK_RUNNING, __ATOMIC_RELEASE);
            if (cur != pc->idle) apic_timer_ensure_active(pc->cpu_id);
        }
        return;
    }

    if (next != pc->idle) apic_timer_ensure_active(pc->cpu_id);

    /* Wait until any other CPU finishes context_switch away from `next`. */
    while (__atomic_load_n(&next->on_cpu, __ATOMIC_ACQUIRE) != 0) {
        __asm__ volatile ("pause");
    }
    __atomic_store_n(&next->on_cpu, 1, __ATOMIC_RELEASE);

    u64 ktop = next->stack ? (u64)(next->stack + SCHED_STACK_SIZE)
                           : gdt_get_kernel_stack(pc->cpu_id);
    gdt_set_kernel_stack(pc->cpu_id, ktop);
    pc->kernel_rsp = ktop;

    fpu_save(cur->fpu_state);
    next->state = TASK_RUNNING;
    next->slice_ticks = 0;
    next->need_resched = 0;
    next->cpu = pc->cpu_id;
    pc->current = next;
    __atomic_store_n(&active_tasks[pc->cpu_id], next, __ATOMIC_RELEASE);
    fpu_restore(next->fpu_state);

    wrmsr(MSR_FS_BASE, next->tls_base);
    vmm_switch_mm(cur->mm, next->mm);

    pc->prev_task = cur;
    pc->prev_requeue = requeue_cur;
    context_switch(&cur->rsp, next->rsp);
    sched_finish_switch();
}

static task_t *rq_pick_live(runqueue_t *rq, task_t *dead_picked[16], u32 *dead_count) {
    task_t *next = rq_pick_next(rq);
    while (next && next->state == TASK_DEAD) {
        if (next->reap_queued) {
            next = rq_pick_next(rq);
            continue;
        }
        if (*dead_count < 16) dead_picked[(*dead_count)++] = next;
        else sched_queue_deferred_reap(next);
        next = rq_pick_next(rq);
    }
    return next;
}

/* Hierarchical work-stealing load balancer: local 4-CPU cluster first, then global */
static task_t *sched_steal_task(u32 dst_cpu, task_t *dead_picked[16], u32 *dead_count) {
    u32 sched_cpus = smp_sched_cpu_count();
    if (sched_cpus <= 1) return NULL;
    if (sched_cpus > MAX_CPUS) sched_cpus = MAX_CPUS;

    u32 best_victim = MAX_CPUS;
    u32 best_cnt = 0;

    /* Phase 1: check local 4-CPU LLC cluster */
    u32 cluster_base = dst_cpu & ~3u;
    u32 cluster_end = cluster_base + 4u;
    if (cluster_end > sched_cpus) cluster_end = sched_cpus;
    for (u32 c = cluster_base; c < cluster_end; c++) {
        if (c == dst_cpu) continue;
        runqueue_t *vrq = sched_rq(c);
        if (!vrq) continue;
        u32 cnt = __atomic_load_n(&vrq->count, __ATOMIC_RELAXED);
        if (cnt > best_cnt) { best_cnt = cnt; best_victim = c; }
    }

    /* Phase 2: check all other online CPUs */
    if (best_victim == MAX_CPUS) {
        for (u32 c = 0; c < sched_cpus; c++) {
            if (c == dst_cpu) continue;
            runqueue_t *vrq = sched_rq(c);
            if (!vrq) continue;
            u32 cnt = __atomic_load_n(&vrq->count, __ATOMIC_RELAXED);
            if (cnt > best_cnt) { best_cnt = cnt; best_victim = c; }
        }
    }

    if (best_victim == MAX_CPUS || best_cnt == 0) return NULL;

    runqueue_t *dst_rq = sched_rq(dst_cpu);
    runqueue_t *vic_rq = sched_rq(best_victim);
    if (!dst_rq || !vic_rq || dst_cpu == best_victim) return NULL;

    u32 lo_id = dst_cpu < best_victim ? dst_cpu : best_victim;
    u32 hi_id = dst_cpu < best_victim ? best_victim : dst_cpu;
    runqueue_t *lo_rq = sched_rq(lo_id);
    runqueue_t *hi_rq = sched_rq(hi_id);

    spin_lock(&lo_rq->lock);
    spin_lock_nested(&hi_rq->lock);

    task_t *stolen = NULL;
    rb_node_t *node = rb_first_cached(&vic_rq->rb_root);
    u32 guard = 0;
    while (node && guard++ < 16) {
        rb_node_t *nxt = rb_next(node);
        task_t *cand = rb_entry(node, task_t, rq_node);
        if (cand->state == TASK_DEAD) {
            rq_remove_task(vic_rq, cand);
            if (!cand->reap_queued) {
                if (*dead_count < 16) dead_picked[(*dead_count)++] = cand;
                else sched_queue_deferred_reap(cand);
            }
            node = nxt;
            continue;
        }
        if (__atomic_load_n(&cand->on_cpu, __ATOMIC_ACQUIRE) == 0 &&
            task_allows_cpu(cand, dst_cpu)) {
            rq_remove_task(vic_rq, cand);
            cand->cpu = dst_cpu;
            stolen = cand;
            vic_rq->nr_switches++;
            break;
        }
        node = nxt;
    }

    spin_unlock(&hi_rq->lock);
    spin_unlock(&lo_rq->lock);
    return stolen;
}

void sched_yield(void) {
    if (!sched_enabled) return;
    u64 rf = 0;
    __asm__ volatile("pushfq; pop %0" : "=r"(rf));
    if (rf & 0x200ULL) {
        percpu_preempt_inc();
        sched_reap_deferred_dead_tasks();
        percpu_preempt_dec();
    }
    cli();
    percpu_t *pc = this_cpu();
    u32 cpu = pc->cpu_id;
    runqueue_t *rq = sched_rq(cpu);
    if (!rq) rq = &g_bsp_rq;

    spin_lock(&rq->lock);
    task_t *cur = pc->current;
    task_t *dead_picked[16];
    u32 dead_count = 0;
    task_t *next = rq_pick_live(rq, dead_picked, &dead_count);
    spin_unlock(&rq->lock);

    if (!next && (cur == pc->idle || !cur || cur->state != TASK_RUNNING)) {
        next = sched_steal_task(cpu, dead_picked, &dead_count);
    }

    for (u32 i = 0; i < dead_count; i++)
        sched_queue_deferred_reap(dead_picked[i]);

    if (!next) {
        /* If current is runnable or we are already idle, stay put; if current exited/blocked, drop to idle. */
        if (!cur || cur == pc->idle || cur->state == TASK_RUNNING) {
            sti();
            return;
        }
        next = pc->idle;
    }

    bool requeue_cur = false;
    if (cur && cur != pc->idle && cur->state == TASK_RUNNING) {
        cur->vol_switches++;
        cur->slice_ticks = 0;
        cur->need_resched = 0;
        cur->state = TASK_READY;
        requeue_cur = true;
    }

    switch_to(next, requeue_cur);
    sti();
}

void sched_drain_deferred_reaps(void) {
    if (!sched_enabled) return;
    percpu_preempt_inc();
    sched_reap_deferred_dead_tasks();
    percpu_preempt_dec();
}

void sched_maybe_preempt(void) {
    percpu_t *pc = this_cpu();
    task_t *cur = pc->current;
    if (!sched_enabled || !cur) return;
    if (__atomic_load_n(&pc->preempt_count, __ATOMIC_RELAXED) > 0 || pc->lock_depth > 0) return;
    if (cur->state != TASK_RUNNING || cur == pc->idle) return;
    u64 thr_until = 0;
    if (cur->cgroup && !cur->pending_kill && !(cur->signal_pending & (1u << SIGKILL)) &&
        cgroup_is_throttled(cur->cgroup, &thr_until)) {
        cur->need_resched = 0;
        sched_sleep_until(thr_until);
        return;
    }
    if (!cur->need_resched) return;
    cur->need_resched = 0;
    sched_yield();
}

void sched_unblock(task_t *t) {
    if (!t) return;
    for (;;) {
        task_state_t st = __atomic_load_n(&t->state, __ATOMIC_ACQUIRE);
        if (st != TASK_BLOCKED && st != TASK_STOPPED) return;
        if (__atomic_compare_exchange_n(&t->state, &st, TASK_READY, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            break;
        }
    }
    sched_enqueue_task(t, true);
}

/* Phase 9 t6: periodic active-CPU load balancer (complements idle steal). */
static void sched_balance_once(void) {
    u32 ncpus = smp_sched_cpu_count();
    if (ncpus < 2) return;
    if (ncpus > MAX_CPUS) ncpus = MAX_CPUS;
    int busy = -1, idle = -1;
    u32 maxc = 0, minc = 0xFFFFFFFFu;
    for (u32 c = 0; c < ncpus; c++) {
        runqueue_t *rq = sched_rq(c);
        if (!rq) continue;
        u32 cnt = __atomic_load_n(&rq->count, __ATOMIC_RELAXED);
        if (cnt > maxc) { maxc = cnt; busy = (int)c; }
        if (cnt < minc) { minc = cnt; idle = (int)c; }
    }
    if (busy < 0 || idle < 0 || busy == idle || maxc <= minc + 1) return;
    runqueue_t *brq = sched_rq((u32)busy);
    runqueue_t *irq_ = sched_rq((u32)idle);
    if (!brq || !irq_) return;
    task_t *move = NULL;
    u64 bf = spin_lock_irqsave(&brq->lock);
    for (rb_node_t *n = rb_first_cached(&brq->rb_root); n; n = rb_next(n)) {
        task_t *t = rb_entry(n, task_t, rq_node);
        if (!task_allows_cpu(t, (u32)idle)) continue;
        if (__atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE)) continue;
        move = t;
        break;
    }
    if (move) rq_remove_task(brq, move);
    spin_unlock_irqrestore(&brq->lock, bf);
    if (move) {
        move->cpu = (u32)idle;
        u64 ifl = spin_lock_irqsave(&irq_->lock);
        move->vruntime = irq_->min_vruntime;
        rq_insert(irq_, move);
        spin_unlock_irqrestore(&irq_->lock, ifl);
        __atomic_fetch_add(&g_balance_migrations, 1, __ATOMIC_RELAXED);
        sched_wake_cpu_if_idle((u32)idle);
    }
}

void sched_get_balance_stats(u64 *checks, u64 *migrations) {
    if (checks) *checks = __atomic_load_n(&g_balance_checks, __ATOMIC_RELAXED);
    if (migrations) *migrations = __atomic_load_n(&g_balance_migrations, __ATOMIC_RELAXED);
}

void sched_tick(void) {
    percpu_t *pc = this_cpu();
    pc->ticks++;
    task_t *cur = pc->current;
    if (cur) {
        cur->ticks++;
        cur->slice_ticks++;
        cur->stime++;
        /* Weight-based vruntime: lower weight = faster vruntime growth */
        cur->vruntime += SCHED_VRUNTIME_TICK / (cur->weight ? cur->weight : 1);
        /* AI hint adjustments */
        if (cur->ai_hint == AI_HINT_BATCH)
            cur->vruntime -= 128; /* Slight advantage for batch jobs */
        if (cur == pc->idle) {
            pc->idle_ticks++;
        } else {
            if (cur->cgroup) {
                u64 thr_until = 0;
                if (cgroup_account_cpu(cur->cgroup, 10000ULL, &thr_until)) {
                    cur->need_resched = 1;
                }
            }
            if (cur->slice_ticks >= sched_effective_slice_ticks(sched_rq(pc->cpu_id), cur)) {
                cur->need_resched = 1;
            }
        }
    }

    /* Wake sleepers using global monotonic tick counter (driven by CPU 0) */
    if (pc->cpu_id == 0) {
        if ((pc->ticks % 50u) == 0) {
            __atomic_fetch_add(&g_balance_checks, 1, __ATOMIC_RELAXED);
            sched_balance_once();
        }
        cgroup_tick_psi();
        u64 now = pit_get_ticks();
        spin_lock(&sleep_lock);
        task_t **pp = &sleep_head;
        while (*pp) {
            task_t *t = *pp;
            if (t->wakeup_tick <= now) {
                *pp = t->wait_next; t->wait_next = NULL;
                sched_unblock(t);
            } else pp = &t->wait_next;
        }
        spin_unlock(&sleep_lock);
    }

    /* Mark reschedule needed if killed or stopped */
    if (cur && (cur->pending_kill || cur->signal_pending)) {
        if (cur->pending_kill || (cur->signal_pending & (1 << SIGKILL))) {
            cur->need_resched = 1;
        } else if (cur->signal_pending & ((1 << SIGSTOP) | (1 << SIGTSTP))) {
            /* Defer stopping to deliver_pending_signals() at syscall/user return
               so a running task is never marked TASK_STOPPED mid-sleep or double-enqueued. */
            cur->need_resched = 1;
        }
    }

    /* Involuntary preemption disabled from IRQ: yielding here calls context_switch while
       the IST/interrupt stack is active and breaks IRET frames (bogus RIP/CR2 at ~NULL+off). */
    if (cur) cur->invol_switches++;
}

/* LAPIC timer ISR — drives preemption and is the system tick source. In NO_HZ
 * mode, active CPUs re-arm a 10 ms one-shot while idle CPUs suppress periodic ticks
 * and wake cleanly at the earliest sleeper deadline or external IRQ/IPI. */
static volatile u64 g_nohz_cpu0_deadline_tick = 0;

static void timer_isr(interrupt_frame_t *f) {
    (void)f;
    u64 t0_ns = clock_monotonic_ns();
    u32 cpu = this_cpu()->cpu_id;
    bool was_nohz = apic_cpu_in_nohz(cpu);
    apic_timer_on_irq(cpu);
    if (cpu == 0) {
        if (was_nohz && clock_is_calibrated()) {
            u64 target = apic_calc_monotonic_ticks();
            u64 cur_t = pit_get_ticks();
            if (target <= cur_t) target = cur_t + 1ULL;
            pit_sync_ticks_at_least(target);
        } else {
            pit_tick_advance();
        }
    }
    apic_eoi();
    sched_tick();
    metrics_record_irq(clock_monotonic_ns() - t0_ns);
    if (!was_nohz) {
        apic_timer_rearm_active(cpu);
    }
}
void sched_install_timer(void) { idt_register_handler(0x20, timer_isr); }
void sched_enable(void)        { sched_enabled = 1; }

static u64 sched_next_idle_horizon_ns(u64 *deadline_tick_out) {
    u64 now = pit_get_ticks();
    u64 min_wake = now + 125ULL; /* 1.25s max NO_HZ horizon (< 1 IRQ/s) */
    spin_lock(&sleep_lock);
    for (task_t *t = sleep_head; t; t = t->wait_next) {
        if (t->wakeup_tick < min_wake) {
            min_wake = t->wakeup_tick;
        }
    }
    spin_unlock(&sleep_lock);
    if (deadline_tick_out) *deadline_tick_out = min_wake;
    if (min_wake <= now) return 0ULL;
    return (min_wake - now) * 10000000ULL;
}

void sched_cpu_idle(void) {
    sched_yield();
    cli();
    percpu_t *pc = this_cpu();
    u32 cpu = pc->cpu_id;
    runqueue_t *rq = sched_rq(cpu);
    if (!rq || __atomic_load_n(&rq->count, __ATOMIC_RELAXED) > 0 ||
        pc->current != pc->idle) {
        sti();
        return;
    }

    if (!apic_nohz_enabled()) {
        apic_nohz_record_halt(cpu);
        __asm__ volatile ("sti; hlt");
        return;
    }

    u64 horizon_ns = 1250000000ULL;
    if (cpu == 0) {
        u64 dtick = 0;
        horizon_ns = sched_next_idle_horizon_ns(&dtick);
        __atomic_store_n(&g_nohz_cpu0_deadline_tick, dtick, __ATOMIC_RELEASE);
    }

    if (cpu > 0 || horizon_ns > 10000000ULL) {
        apic_nohz_enter_idle(cpu, horizon_ns);
        __asm__ volatile ("sti; hlt");
        bool has_work = (__atomic_load_n(&rq->count, __ATOMIC_RELAXED) > 0);
        apic_nohz_exit_idle(cpu, has_work);
    } else {
        apic_nohz_record_halt(cpu);
        __asm__ volatile ("sti; hlt");
    }
}

void sched_start(void) {
    sched_enabled = 1; sti();
    for (;;) { sched_cpu_idle(); }
}

static void sleep_remove_locked(task_t *t) {
    task_t **pp = &sleep_head;
    while (*pp) {
        if (*pp == t) {
            *pp = t->wait_next;
            t->wait_next = NULL;
            return;
        }
        pp = &(*pp)->wait_next;
    }
}

void sched_add_sleep_waiter(task_t *t, u64 deadline_tick) {
    if (!t) return;
    u64 f = spin_lock_irqsave(&sleep_lock);
    t->wakeup_tick = deadline_tick;
    t->wait_next = sleep_head;
    sleep_head = t;
    spin_unlock_irqrestore(&sleep_lock, f);
    if (percpu_is_ready() && percpu_current_id() != 0 &&
        apic_cpu_in_nohz(0) &&
        deadline_tick < __atomic_load_n(&g_nohz_cpu0_deadline_tick, __ATOMIC_ACQUIRE)) {
        apic_send_ipi(percpu_get(0)->apic_id, APIC_VEC_RESCHED);
    }
}

void sched_remove_sleep_waiter(task_t *t) {
    if (!t) return;
    u64 f = spin_lock_irqsave(&sleep_lock);
    sleep_remove_locked(t);
    spin_unlock_irqrestore(&sleep_lock, f);
}

void sched_park_blocked(bool has_timeout) {
    percpu_t *pc = this_cpu();
    task_t *cur = pc->current;
    runqueue_t *rq = sched_rq(pc->cpu_id);
    if (!rq) rq = &g_bsp_rq;

    spin_lock(&rq->lock);
    task_t *dead_picked[16];
    u32 dead_count = 0;
    task_t *next = rq_pick_live(rq, dead_picked, &dead_count);
    spin_unlock(&rq->lock);

    if (!next) next = sched_steal_task(pc->cpu_id, dead_picked, &dead_count);

    for (u32 i = 0; i < dead_count; i++)
        sched_queue_deferred_reap(dead_picked[i]);

    if (!next) {
        if (__atomic_load_n(&cur->state, __ATOMIC_ACQUIRE) == TASK_READY) {
            next = cur;
        } else {
            next = pc->idle;
        }
    }
    switch_to(next, false);
    sti();

    if (has_timeout) {
        sched_remove_sleep_waiter(cur);
    }
}

void sched_sleep_until(u64 deadline_tick) {
    cli();
    percpu_t *pc = this_cpu();
    task_t *cur = pc->current;
    if (cur == pc->idle) { sti(); return; }

    spin_lock(&sleep_lock);
    __atomic_store_n(&cur->state, TASK_BLOCKED, __ATOMIC_RELEASE);
    cur->wakeup_tick = deadline_tick;
    cur->wait_next = sleep_head; sleep_head = cur;
    spin_unlock(&sleep_lock);

    if (pc->cpu_id != 0 && apic_cpu_in_nohz(0) &&
        deadline_tick < __atomic_load_n(&g_nohz_cpu0_deadline_tick, __ATOMIC_ACQUIRE)) {
        apic_send_ipi(percpu_get(0)->apic_id, APIC_VEC_RESCHED);
    }

    sched_park_blocked(true);
}

/* ---- fork ---- */

/* Child must first appear on the run queue with a valid context_switch tail; the duplicated
 * syscall stack alone is not enough.  Build the same frame shape as sched_spawn, then the
 * trampoline jumps into syscall_exit_from_dispatch with RAX=0. */
static bool sched_fork_arm_child(task_t *child, task_t *parent, u64 frame_ptr) {
    if (frame_ptr < (u64)parent->stack ||
        frame_ptr + sizeof(syscall_frame_t) > (u64)parent->stack + SCHED_STACK_SIZE) {
        kprintf("[SCHED] fork: syscall_frame outside parent stack\n");
        return false;
    }
    u64 frame_off = frame_ptr - (u64)parent->stack;
    u64 child_frame_addr = (u64)child->stack + frame_off;
    syscall_frame_t *child_frame = (syscall_frame_t *)child_frame_addr;
    child_frame->rax = 0;

    if (frame_off < 72) {
        kprintf("[SCHED] fork: syscall_frame too shallow for bootstrap frame\n");
        return false;
    }
    u64 *frame = (u64 *)(child_frame_addr - 72);

    frame[0] = 0x002; /* IF=0 until sched_finish_switch() runs in fork_child_trampoline */
    frame[1] = 0;
    frame[2] = 0;
    frame[3] = 0;
    frame[4] = 0;
    frame[5] = 0;
    frame[6] = 0;
    frame[7] = (u64)fork_child_trampoline;
    frame[8] = child_frame_addr;

    child->rsp = (u64)frame;
    return true;
}

i64 sys_fork(u64 syscall_resume_rsp) {
    task_t *parent = sched_current();
    if (!parent) return -1;
    cgroup_t *cg = parent->cgroup ? parent->cgroup : cgroup_root();
    if (!cgroup_can_fork(cg)) return -1;
    if (parent->mm) {
        u64 nproc = vmm_mm_rlimit_nproc(parent->mm);
        if (nproc != 0 && (u64)parent->child_count >= nproc) return -1;
    }

    if (!task_cache)
        task_cache = kmem_cache_create("task_t", sizeof(task_t), 16);
    task_t *child = (task_t *)kmem_cache_alloc(task_cache);
    if (!child) return -1;

    /* Copy parent state */
    memcpy(child, parent, sizeof(task_t));
    child->cgroup = cg;
    child->cgroup_attached = 0;
    if (!cgroup_on_fork_attach(cg)) {
        kmem_cache_free(task_cache, child);
        return -1;
    }
    child->cgroup_attached = 1;
    child->id = __atomic_fetch_add(&next_id, 1, __ATOMIC_RELAXED);
    if (parent->pid_ns_id > 0) {
        child->vpid = yam_ns_alloc_vpid(parent->pid_ns_id);
    }
    child->parent = NULL;
    child->children_head = NULL;
    child->children_tail = NULL;
    child->sibling_prev = NULL;
    child->sibling_next = NULL;
    child->child_count = 0;
    child->files = NULL;
    child->state = TASK_READY;
    child->on_cpu = 0;
    child->exit_code = 0;
    child->signal_pending = 0;
    child->start_tick = pit_get_ticks();
    child->utime = child->stime = 0;
    child->vol_switches = child->invol_switches = 0;
    child->slice_ticks = 0;
    child->need_resched = 0;
    child->accounted = 0;
    child->reap_queued = 0;
    child->stack = NULL;
    child->fpu_state = NULL;
    child->mm = NULL;
    child->graph_node = TASK_GRAPH_NODE_INVALID;
    child->next = NULL;
    child->wait_next = NULL;
    child->reap_next = NULL;
    child->tls_base = parent->tls_base;
    child->thread_group = 0;
    child->robust_list_head = 0;
    child->robust_list_len = 0;
    child->on_sigaltstack = 0;
    sched_tg_init_singleton(child);

    /* Allocate new kernel stack */
    child->stack = (u8 *)vmm_alloc_kernel_stack(SCHED_STACK_SIZE);
    if (!child->stack) {
        sched_destroy_task_resources(child, false, false, true);
        return -1;
    }
    memcpy(child->stack, parent->stack, SCHED_STACK_SIZE);

    /* FPU state (64-byte aligned for xsave64/xrstor64) */
    child->fpu_state = fpu_state_alloc();
    if (!child->fpu_state) {
        sched_destroy_task_resources(child, false, false, true);
        return -1;
    }
    if (parent->fpu_state) {
        if (parent == this_cpu()->current) fpu_save(parent->fpu_state);
        memcpy(child->fpu_state, parent->fpu_state, fpu_state_size());
    }

    /* CoW address space (refcounted mm_struct) */
    if (parent->mm) {
        child->mm = vmm_mm_fork(parent->mm);
        if (!child->mm) {
            sched_destroy_task_resources(child, false, false, true);
            return -1;
        }
    }

    child->graph_node = yamgraph_node_create(YAM_NODE_TASK, child->name, child);
    if (child->graph_node == TASK_GRAPH_NODE_INVALID) {
        sched_destroy_task_resources(child, child->mm != NULL, false, true);
        return -1;
    }
    child->sec_flags = parent->sec_flags;
    child->mac_label = parent->mac_label;
    child->jit_cap_edge = 0;
    memset(child->cap_edges, 0, sizeof(child->cap_edges));
    yamgraph_inherit_caps(child, parent);

    if (!sched_fork_arm_child(child, parent, syscall_resume_rsp)) {
        sched_destroy_task_resources(child, child->mm != NULL, false, true);
        return -1;
    }

    if (parent->files) {
        child->files = files_clone(parent->files);
        if (!child->files) {
            sched_destroy_task_resources(child, child->mm != NULL, false, true);
            return -1;
        }
    }

    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    sched_pid_register_locked(child);
    task_add_child_locked(parent, child);
    spin_unlock_irqrestore(&g_task_tree_lock, tf);

    /* Add to run queue across all schedulable CPUs */
    sched_enqueue_task(child, false);
    __atomic_fetch_add(&total_tasks, 1, __ATOMIC_RELAXED);
    child->accounted = 1;
    __atomic_fetch_add(&lifetime_tasks_created, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&lifetime_processes_forked, 1, __ATOMIC_RELAXED);

    return (parent->pid_ns_id > 0 && child->vpid > 0) ? (i64)child->vpid : (i64)child->id;
}

i64 sched_waitpid(i64 pid, i32 *status, u32 options) {
    task_t *cur = sched_current();
    if (!cur) return -1;

    for (;;) {
        task_t *reaped = NULL;
        i32 wait_status = 0;

        u64 tf = spin_lock_irqsave(&g_task_tree_lock);
        if (pid > 0) {
            task_t *child = NULL;
            if (cur->pid_ns_id > 0) {
                for (task_t *c = cur->children_head; c; c = c->sibling_next) {
                    if (c->pid_ns_id == cur->pid_ns_id && c->vpid == (u64)pid) {
                        child = c;
                        break;
                    }
                }
            } else {
                child = sched_find_by_pid_locked((u64)pid);
            }
            if (child && child->parent == cur &&
                (child->state == TASK_ZOMBIE || child->state == TASK_DEAD)) {
                wait_status = (child->exit_code & 0xFF) << 8;
                child->state = TASK_DEAD;
                sched_unlink_from_parent_locked(child);
                sched_tg_unlink_locked(child);
                sched_pid_unregister_locked(child);
                reaped = child;
            }
        } else {
            for (task_t *child = cur->children_head; child; child = child->sibling_next) {
                if (child->state == TASK_ZOMBIE || child->state == TASK_DEAD) {
                    wait_status = (child->exit_code & 0xFF) << 8;
                    child->state = TASK_DEAD;
                    sched_unlink_from_parent_locked(child);
                    sched_tg_unlink_locked(child);
                    sched_pid_unregister_locked(child);
                    reaped = child;
                    break;
                }
            }
        }
        spin_unlock_irqrestore(&g_task_tree_lock, tf);

        if (reaped) {
            /* Ensure remote CPU has finished switching away from child stack */
            while (__atomic_load_n(&reaped->on_cpu, __ATOMIC_ACQUIRE) != 0) {
                __asm__ volatile ("pause");
            }
            if (status) *status = wait_status;
            i64 ret = (cur->pid_ns_id > 0 && reaped->pid_ns_id == cur->pid_ns_id && reaped->vpid > 0)
                      ? (i64)reaped->vpid : (i64)reaped->id;
            sched_drop_task_count(reaped);
            bool owns_address_space = (reaped->mm != NULL);
            __atomic_fetch_add(&lifetime_tasks_reaped, 1, __ATOMIC_RELAXED);
            if (reaped->id < 24) {
                kprintf("[SCHED] reaped child pid=%ld status=0x%x parent=%lu\n",
                        ret, wait_status, cur->id);
            }
            sched_destroy_task_resources(reaped, owns_address_space, true, true);
            return ret;
        }
        /* No zombie child found — sleep and try again */
        if (options & 1) return 0; /* WNOHANG-compatible first slice */
        task_sleep_ms(10);
    }
}

static bool waitid_matches(task_t *cur, task_t *c, int idtype, u64 id) {
    if (!cur || !c || c->parent != cur) return false;
    if (idtype == YAM_P_ALL) return true;
    if (idtype == YAM_P_PID) {
        if (cur->pid_ns_id > 0) return (c->pid_ns_id == cur->pid_ns_id && c->vpid == id);
        return (c->id == id);
    }
    if (idtype == YAM_P_PGID) {
        u64 target_pgid = (id == 0) ? (cur->pgid ? cur->pgid : cur->id) : id;
        return (c->pgid == target_pgid);
    }
    return false;
}

i64 sched_waitid(int idtype, u64 id, yam_waitid_info_t *info, u32 options) {
    task_t *cur = sched_current();
    if (!cur) return -3; /* -ESRCH */
    if (idtype != YAM_P_ALL && idtype != YAM_P_PID && idtype != YAM_P_PGID) return -22; /* -EINVAL */
    if (!(options & YAM_WEXITED)) return -22;

    for (;;) {
        task_t *reaped = NULL;
        yam_waitid_info_t out;
        memset(&out, 0, sizeof(out));
        bool any_match = false;
        bool found_zombie = false;

        u64 tf = spin_lock_irqsave(&g_task_tree_lock);
        for (task_t *child = cur->children_head; child; child = child->sibling_next) {
            if (!waitid_matches(cur, child, idtype, id)) continue;
            any_match = true;
            if (child->state == TASK_ZOMBIE || child->state == TASK_DEAD) {
                found_zombie = true;
                out.si_signo = SIGCHLD;
                out.si_errno = 0;
                out.si_code = (child->signal_pending & (1u << SIGKILL)) ? YAM_CLD_KILLED : YAM_CLD_EXITED;
                out.si_pid = (cur->pid_ns_id > 0 && child->pid_ns_id == cur->pid_ns_id && child->vpid > 0)
                             ? (i64)child->vpid : (i64)child->id;
                out.si_uid = child->uid;
                out.si_status = child->exit_code & 0xFF;
                if (!(options & YAM_WNOWAIT)) {
                    child->state = TASK_DEAD;
                    sched_unlink_from_parent_locked(child);
                    sched_tg_unlink_locked(child);
                    sched_pid_unregister_locked(child);
                    reaped = child;
                }
                break;
            }
        }
        spin_unlock_irqrestore(&g_task_tree_lock, tf);

        if (found_zombie) {
            if (reaped) {
                while (__atomic_load_n(&reaped->on_cpu, __ATOMIC_ACQUIRE) != 0) {
                    __asm__ volatile ("pause");
                }
                sched_drop_task_count(reaped);
                bool owns_mm = (reaped->mm != NULL);
                __atomic_fetch_add(&lifetime_tasks_reaped, 1, __ATOMIC_RELAXED);
                sched_destroy_task_resources(reaped, owns_mm, true, true);
            }
            if (info) *info = out;
            return 0;
        }
        if (!any_match) return -10; /* -ECHILD */
        if (options & YAM_WNOHANG) {
            if (info) memset(info, 0, sizeof(*info));
            return 0;
        }
        task_sleep_ms(10);
    }
}

i64 sys_kill(u64 pid, u32 sig) {
    if (sig >= SIG_MAX) return -1;
    if ((i64)pid < 0) {
        return sched_send_signal_pgrp((u64)(-(i64)pid), sig) > 0 ? 0 : -1;
    }
    task_t *cur = sched_current();
    if (cur && pid != cur->id && !yamgraph_task_check_cap(cur, YAM_CAP_PROC, YAM_PERM_DESTROY)) {
        kprintf_color(0xFFFF5555,
                      "[SEC-AUDIT] cap_deny kill target=%lu pid=%lu uid=%u\n",
                      pid, cur->id, cur->uid);
        return -1;
    }
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    task_t *t = NULL;
    if (cur && cur->pid_ns_id > 0) {
        t = sched_find_by_pid_locked(pid);
        if (!t || t->pid_ns_id != cur->pid_ns_id || t->vpid != pid) {
            /* Scan container children/tasks when virtual PID != global ID */
            t = NULL;
            for (u32 b = 0; b < PID_HASH_BUCKETS && !t; b++) {
                for (task_t *it = g_pid_hash[b]; it; it = it->pid_hash_next) {
                    if (it->pid_ns_id == cur->pid_ns_id && it->vpid == pid) { t = it; break; }
                }
            }
        }
    } else {
        t = sched_find_by_pid_locked(pid);
    }
    if (t) {
        if (sig == SIGCONT) {
            t->signal_pending &= ~((1u << SIGSTOP) | (1u << SIGTSTP));
        }
        __atomic_fetch_or(&t->signal_pending, (1u << sig), __ATOMIC_ACQ_REL);
        t->need_resched = 1;
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    if (!t) return -1;
    if (sig == SIGCONT && t->state == TASK_STOPPED) {
        sched_unblock(t);
    }
    if (t->state == TASK_BLOCKED && (sig == SIGKILL || sig == SIGCONT || sig == SIGTSTP ||
                                     t->sig_handlers[sig] != NULL)) {
        sched_remove_sleep_waiter(t);
        sched_unblock(t);
    }
    return 0;
}

void sched_set_nice(task_t *t, i8 nice) {
    if (nice < MIN_NICE) nice = MIN_NICE;
    if (nice > MAX_NICE) nice = MAX_NICE;
    t->nice = nice;
    t->weight = weight_for_nice(nice);
}

void sched_set_affinity(task_t *t, u64 mask) { task_set_affinity_u64(t, mask); }
u64  sched_get_affinity(task_t *t) { return t->cpu_affinity; }
void sched_set_ai_hint(task_t *t, u8 hint) { t->ai_hint = hint; }

void sched_print_stats(void) {
    kprintf_color(0xFF00DDFF, "\n[SCHED] === Scheduler Statistics ===\n");
    kprintf("  Total tasks: %lu\n", __atomic_load_n(&total_tasks, __ATOMIC_RELAXED));
    kprintf("  Lifetime: created=%lu forked=%lu threads=%lu reaped=%lu freed_tasks=%lu\n",
            lifetime_tasks_created, lifetime_processes_forked,
            lifetime_threads_created, lifetime_tasks_reaped,
            lifetime_task_objects_freed);
    kprintf("  Cleanup: stacks=%lu pml4=%lu vmas=%lu fd_tables=%lu graph_nodes=%lu\n",
            lifetime_kernel_stacks_freed, lifetime_user_pml4s_destroyed,
            lifetime_vma_lists_destroyed, lifetime_fd_tables_closed,
            lifetime_graph_nodes_destroyed);
    kprintf("  Orphans: detached=%lu detached_reaped=%lu\n",
            lifetime_orphans_detached, lifetime_detached_tasks_reaped);
    u32 ncpus = smp_cpu_count();
    if (ncpus == 0) ncpus = 1;
    if (ncpus > MAX_CPUS) ncpus = MAX_CPUS;
    for (u32 c = 0; c < ncpus; c++) {
        runqueue_t *rq = sched_rq(c);
        if (rq && (rq->count > 0 || c == 0)) {
            kprintf("  CPU%u: %u ready, min_vrt=%lu\n",
                    c, rq->count, rq->min_vruntime);
        }
    }
}

void sched_get_info(sched_info_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->detected_cpus = smp_cpu_count();
    out->schedulable_cpus = smp_sched_cpu_count();
    out->total_tasks = (u32)__atomic_load_n(&total_tasks, __ATOMIC_RELAXED);
    out->ticks = pit_get_ticks();
    out->x2apic_enabled = apic_is_x2apic() ? 1u : 0u;
    out->pcid_enabled = security_pcid_enabled() ? 1u : 0u;
    out->lifetime_tasks_created = __atomic_load_n(&lifetime_tasks_created, __ATOMIC_RELAXED);
    out->lifetime_processes_forked = __atomic_load_n(&lifetime_processes_forked, __ATOMIC_RELAXED);
    out->lifetime_threads_created = __atomic_load_n(&lifetime_threads_created, __ATOMIC_RELAXED);
    out->lifetime_tasks_reaped = __atomic_load_n(&lifetime_tasks_reaped, __ATOMIC_RELAXED);
    out->lifetime_task_objects_freed = __atomic_load_n(&lifetime_task_objects_freed, __ATOMIC_RELAXED);
    out->lifetime_kernel_stacks_freed = __atomic_load_n(&lifetime_kernel_stacks_freed, __ATOMIC_RELAXED);
    out->lifetime_user_pml4s_destroyed = __atomic_load_n(&lifetime_user_pml4s_destroyed, __ATOMIC_RELAXED);
    out->lifetime_vma_lists_destroyed = __atomic_load_n(&lifetime_vma_lists_destroyed, __ATOMIC_RELAXED);
    out->lifetime_fd_tables_closed = __atomic_load_n(&lifetime_fd_tables_closed, __ATOMIC_RELAXED);
    out->lifetime_graph_nodes_destroyed = __atomic_load_n(&lifetime_graph_nodes_destroyed, __ATOMIC_RELAXED);
    out->lifetime_orphans_detached = __atomic_load_n(&lifetime_orphans_detached, __ATOMIC_RELAXED);
    out->lifetime_detached_tasks_reaped = __atomic_load_n(&lifetime_detached_tasks_reaped, __ATOMIC_RELAXED);

    u32 ncpus = smp_cpu_count();
    if (ncpus == 0) ncpus = 1;
    if (ncpus > MAX_CPUS) ncpus = MAX_CPUS;
    for (u32 c = 0; c < ncpus; c++) {
        runqueue_t *rq = sched_rq(c);
        if (rq) {
            u64 f = spin_lock_irqsave(&rq->lock);
            if (c < 16) {
                out->rq_ready[c] = rq->count;
                out->rq_load[c] = rq->load_weight;
            }
            out->ready_tasks += rq->count;
            out->total_switches += rq->nr_switches;
            spin_unlock_irqrestore(&rq->lock, f);
        }

        task_t *active = __atomic_load_n(&active_tasks[c], __ATOMIC_ACQUIRE);
        if (active && active->state == TASK_RUNNING) out->running_tasks++;
    }
}

usize sched_format_procs(char *buf, usize cap) {
    if (!buf || cap == 0) return 0;
    usize used = 0;
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    for (u32 b = 0; b < PID_HASH_BUCKETS && used + 1 < cap; b++) {
        for (task_t *t = g_pid_hash[b]; t && used + 1 < cap; t = t->pid_hash_next) {
            const char *st = "R";
            if (t->state == TASK_BLOCKED) st = "S";
            else if (t->state == TASK_ZOMBIE) st = "Z";
            else if (t->state == TASK_STOPPED) st = "T";
            else if (t->state == TASK_READY) st = "W";
            else if (t->state == TASK_DEAD) continue;
            u64 ppid = t->parent ? t->parent->id : 0;
            int n = ksnprintf(buf + used, cap - used, "%lu\t%lu\t%s\t%u\t%lu\t%s\n",
                              t->id, ppid, st, t->cpu, t->ticks, t->name);
            if (n <= 0) break;
            if ((usize)n >= cap - used) {
                used = cap - 1;
                break;
            }
            used += (usize)n;
        }
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    buf[used] = 0;
    return used;
}

u32 sched_snapshot_tasks(sched_task_snapshot_t *out, u32 max) {
    if (!out || max == 0) return 0;
    u32 count = 0;
    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    for (u32 b = 0; b < PID_HASH_BUCKETS && count < max; b++) {
        for (task_t *t = g_pid_hash[b]; t && count < max; t = t->pid_hash_next) {
            if (t->state == TASK_DEAD) continue;
            sched_task_snapshot_t *dst = &out[count];
            dst->pid = t->id;
            dst->ppid = t->parent ? t->parent->id : 0;
            dst->uid = t->uid;
            dst->cpu = t->cpu;
            dst->nice = t->nice;
            dst->state = (u8)t->state;
            dst->is_user = t->mm ? 1 : 0;
            u64 rss = __atomic_load_n(&t->rss_pages, __ATOMIC_RELAXED);
            if (t->mm) {
                u64 mr = __atomic_load_n(&t->mm->rss_pages, __ATOMIC_RELAXED);
                if (mr > rss) rss = mr;
            }
            dst->rss_pages = rss;
            dst->cpu_ticks = t->ticks;
            dst->start_tick = t->start_tick;
            usize i = 0;
            while (i + 1 < sizeof(dst->name) && i < sizeof(t->name) && t->name[i]) {
                dst->name[i] = t->name[i];
                i++;
            }
            dst->name[i] = 0;
            count++;
        }
    }
    spin_unlock_irqrestore(&g_task_tree_lock, tf);
    return count;
}

/* ---- Kernel threads (User-space threads) ---- */
task_t *sched_thread_create(const char *name, u64 entry, u64 stack_top, u64 arg, u64 tls_base) {
    task_t *parent = sched_current();
    if (!parent) return NULL;
    cgroup_t *cg = parent->cgroup ? parent->cgroup : cgroup_root();
    if (!cgroup_can_fork(cg)) return NULL;
    if (parent->mm) {
        u64 nproc = vmm_mm_rlimit_nproc(parent->mm);
        task_t *tg_lead = parent->tg_leader ? parent->tg_leader : parent;
        if (nproc != 0 && (u64)tg_lead->tg_alive_count >= nproc) return NULL;
    }

    if (!task_cache)
        task_cache = kmem_cache_create("task_t", sizeof(task_t), 16);
    task_t *child = (task_t *)kmem_cache_alloc(task_cache);
    if (!child) return NULL;

    /* Copy parent state */
    memcpy(child, parent, sizeof(task_t));
    child->cgroup = cg;
    child->cgroup_attached = 0;
    if (!cgroup_on_fork_attach(cg)) {
        kmem_cache_free(task_cache, child);
        return NULL;
    }
    child->cgroup_attached = 1;
    child->id = __atomic_fetch_add(&next_id, 1, __ATOMIC_RELAXED);
    if (parent->pid_ns_id > 0) {
        child->vpid = yam_ns_alloc_vpid(parent->pid_ns_id);
    }
    child->parent = NULL;
    child->children_head = NULL;
    child->children_tail = NULL;
    child->sibling_prev = NULL;
    child->sibling_next = NULL;
    child->child_count = 0;
    child->files = NULL;
    child->state = TASK_READY;
    child->on_cpu = 0;
    child->exit_code = 0;
    child->signal_pending = 0;
    child->start_tick = pit_get_ticks();
    child->utime = child->stime = 0;
    child->vol_switches = child->invol_switches = 0;
    child->slice_ticks = 0;
    child->need_resched = 0;
    child->accounted = 0;
    child->reap_queued = 0;
    child->tls_base = tls_base;
    child->thread_group = parent->thread_group ? parent->thread_group : parent->id;
    child->robust_list_head = 0;
    child->robust_list_len = 0;
    child->on_sigaltstack = 0;
    child->pending_kill = 0;
    child->kill_woken = 0;
    child->tg_leader = NULL;
    child->tg_next = NULL;
    child->tg_prev = NULL;
    child->tg_alive_count = 0;
    child->stack = NULL;
    child->fpu_state = NULL;
    child->mm = NULL;
    child->graph_node = TASK_GRAPH_NODE_INVALID;
    child->next = NULL;
    child->wait_next = NULL;
    child->reap_next = NULL;

    /* Give it a name */
    if (name) {
        memset(child->name, 0, sizeof(child->name));
        for (u32 i = 0; i < sizeof(child->name) - 1 && name[i]; i++) child->name[i] = name[i];
    }
    /* Allocate new kernel stack */
    child->stack = (u8 *)vmm_alloc_kernel_stack(SCHED_STACK_SIZE);
    if (!child->stack) {
        sched_destroy_task_resources(child, false, false, true);
        return NULL;
    }
    memset(child->stack, 0, SCHED_STACK_SIZE);

    /* FPU state (64-byte aligned for xsave64/xrstor64) */
    child->fpu_state = fpu_state_alloc();
    if (!child->fpu_state) {
        sched_destroy_task_resources(child, false, false, true);
        return NULL;
    }
    if (parent->fpu_state) memcpy(child->fpu_state, parent->fpu_state, fpu_state_size());

    /* Share address space (refcounted mm_struct, no CoW) */
    child->mm = vmm_mm_get(parent->mm);

    child->graph_node = yamgraph_node_create(YAM_NODE_TASK, child->name, child);
    if (child->graph_node == TASK_GRAPH_NODE_INVALID) {
        sched_destroy_task_resources(child, child->mm != NULL, false, true);
        return NULL;
    }
    child->sec_flags = parent->sec_flags;
    child->mac_label = parent->mac_label;
    child->jit_cap_edge = 0;
    memset(child->cap_edges, 0, sizeof(child->cap_edges));

    /* Set up stack frame for enter_user_mode (IF=0 across switch; iretq restores 0x202) */
    u64 *sp = (u64 *)(child->stack + SCHED_STACK_SIZE);
    
    *--sp = 0x1B;               /* SS = user data | RPL3 */
    *--sp = stack_top;          /* user RSP */
    *--sp = 0x202;              /* RFLAGS */
    *--sp = 0x23;               /* CS = user code | RPL3 */
    *--sp = entry;              /* user RIP */

    /* Context switch frame */
    extern void context_switch_user_thread_stub(void);
    *--sp = arg;                /* Will be popped into r12 by the stub */
    *--sp = (u64)context_switch_user_thread_stub; /* Return address for context_switch */
    *--sp = 0;                  /* rbp */
    *--sp = 0;                  /* rbx */
    *--sp = 0;                  /* r12 */
    *--sp = 0;                  /* r13 */
    *--sp = 0;                  /* r14 */
    *--sp = 0;                  /* r15 */
    *--sp = 0x002;              /* rflags (IF=0 so sched_finish_switch runs unpreempted) */
    
    child->rsp = (u64)sp;

    if (parent->files) child->files = files_get(parent->files);

    u64 tf = spin_lock_irqsave(&g_task_tree_lock);
    task_t *leader = parent->tg_leader ? parent->tg_leader : parent;
    if (leader->pending_kill || parent->pending_kill) {
        spin_unlock_irqrestore(&g_task_tree_lock, tf);
        sched_destroy_task_resources(child, child->mm != NULL, child->files != NULL, true);
        return NULL;
    }
    sched_pid_register_locked(child);
    task_add_child_locked(parent, child);
    sched_tg_link_locked(leader, child);
    spin_unlock_irqrestore(&g_task_tree_lock, tf);

    /* Add to run queue across all schedulable CPUs */
    sched_enqueue_task(child, false);
    __atomic_fetch_add(&total_tasks, 1, __ATOMIC_RELAXED);
    child->accounted = 1;
    __atomic_fetch_add(&lifetime_tasks_created, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&lifetime_threads_created, 1, __ATOMIC_RELAXED);

    return child;
}

