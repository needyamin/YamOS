/* YamKernel — Deterministic OOM Reaper & YAM_NODE_MEMORY Signaling v0.5.0
 * Scores tasks by RSS + nice, protects id <= 2 & core daemons, supports cgroup scoping */
#include "oom.h"
#include "pmm.h"
#include "vmm.h"
#include "../sched/sched.h"
#include "../sched/cgroup.h"
#include "../cpu/percpu.h"
#include "../nexus/graph.h"
#include "../nexus/channel.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"

#define OOM_MAX_PRESSURE_SUBS 16

typedef struct {
    bool           active;
    u64            pid;
    yam_node_id_t  task_node;
    yam_node_id_t  chan_id;
    cgroup_t      *cg;
} oom_pressure_sub_t;

static spinlock_t g_oom_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_OOM, "oom_reaper");
static u64 g_oom_kills = 0;

static yam_node_id_t g_mem_pressure_node = 0;
static u32 g_pressure_level = YAM_PRESSURE_NONE;
static u32 g_pressure_seq = 0;
static oom_pressure_sub_t g_pressure_subs[OOM_MAX_PRESSURE_SUBS];

static void oom_ensure_graph_node(void) {
    yam_node_id_t cur = __atomic_load_n(&g_mem_pressure_node, __ATOMIC_ACQUIRE);
    if (cur != 0 && cur < YAMGRAPH_MAX_NODES) return;
    yam_node_id_t existing = yamgraph_find_node_by_name("memory.pressure");
    if (existing != 0 && existing < YAMGRAPH_MAX_NODES) {
        __atomic_store_n(&g_mem_pressure_node, existing, __ATOMIC_RELEASE);
        return;
    }
    yam_node_id_t nid = yamgraph_node_create(YAM_NODE_MEMORY, "memory.pressure", NULL);
    if (nid != 0 && nid < YAMGRAPH_MAX_NODES) {
        __atomic_store_n(&g_mem_pressure_node, nid, __ATOMIC_RELEASE);
    }
}

static void oom_fill_pressure_snapshot(yam_mem_pressure_t *out, cgroup_t *cg, yam_node_id_t chan_id) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->level = __atomic_load_n(&g_pressure_level, __ATOMIC_ACQUIRE);
    out->seq = __atomic_load_n(&g_pressure_seq, __ATOMIC_ACQUIRE);
    out->free_kb = pmm_free_memory() / 1024ULL;
    out->total_kb = pmm_total_memory() / 1024ULL;
    if (!cg) {
        task_t *cur = sched_current();
        cg = (cur && cur->cgroup) ? cur->cgroup : cgroup_root();
    }
    if (cg) {
        out->cgroup_usage = __atomic_load_n(&cg->mem_usage, __ATOMIC_RELAXED);
        out->cgroup_limit = cg->mem_limit;
    }
    out->chan_node_id = chan_id;
}

void oom_notify_pressure(u32 level, void *cg_ptr) {
    oom_ensure_graph_node();
    __atomic_store_n(&g_pressure_level, level, __ATOMIC_RELEASE);
    u32 seq = __atomic_add_fetch(&g_pressure_seq, 1u, __ATOMIC_ACQ_REL);
    (void)seq;

    if (level == YAM_PRESSURE_NONE) return;
    yam_node_id_t mem_node = __atomic_load_n(&g_mem_pressure_node, __ATOMIC_ACQUIRE);
    if (!mem_node) return;

    yam_mem_pressure_t msg;
    for (u32 i = 0; i < OOM_MAX_PRESSURE_SUBS; i++) {
        if (!g_pressure_subs[i].active) continue;
        if (!yamgraph_node_get(g_pressure_subs[i].task_node)) {
            g_pressure_subs[i].active = false;
            continue;
        }
        if (cg_ptr && g_pressure_subs[i].cg && g_pressure_subs[i].cg != (cgroup_t *)cg_ptr)
            continue;
        yam_channel_t *ch = channel_get(g_pressure_subs[i].chan_id);
        if (!ch) continue;
        oom_fill_pressure_snapshot(&msg, g_pressure_subs[i].cg, ch->node_id);
        (void)channel_send(ch, mem_node, level, &msg, sizeof(msg));
    }
}

void oom_inject_pressure(u32 level) {
    oom_notify_pressure(level, NULL);
}

i64 oom_subscribe_pressure(u64 *chan_id_out) {
    task_t *cur = sched_current();
    if (!cur || cur->graph_node == (u32)~0u) return -1;
    oom_ensure_graph_node();
    yam_node_id_t mem_node = __atomic_load_n(&g_mem_pressure_node, __ATOMIC_ACQUIRE);
    if (!mem_node) return -1;

    u64 f = spin_lock_irqsave(&g_oom_lock);
    for (u32 i = 0; i < OOM_MAX_PRESSURE_SUBS; i++) {
        if (g_pressure_subs[i].active && !yamgraph_node_get(g_pressure_subs[i].task_node)) {
            g_pressure_subs[i].active = false;
        }
        if (g_pressure_subs[i].active && g_pressure_subs[i].pid == cur->id) {
            u64 cid = g_pressure_subs[i].chan_id;
            spin_unlock_irqrestore(&g_oom_lock, f);
            if (chan_id_out) *chan_id_out = cid;
            return 0;
        }
    }

    int slot = -1;
    for (u32 i = 0; i < OOM_MAX_PRESSURE_SUBS; i++) {
        if (!g_pressure_subs[i].active) { slot = (int)i; break; }
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&g_oom_lock, f);
        return -1;
    }

    yam_channel_t *ch = channel_create("yam.memory.pressure", mem_node, cur->graph_node);
    if (!ch) {
        spin_unlock_irqrestore(&g_oom_lock, f);
        return -1;
    }
    g_pressure_subs[slot].active = true;
    g_pressure_subs[slot].pid = cur->id;
    g_pressure_subs[slot].task_node = cur->graph_node;
    g_pressure_subs[slot].chan_id = ch->node_id;
    g_pressure_subs[slot].cg = cur->cgroup ? cur->cgroup : cgroup_root();
    spin_unlock_irqrestore(&g_oom_lock, f);

    if (chan_id_out) *chan_id_out = ch->node_id;
    return 0;
}

i64 oom_poll_pressure(yam_mem_pressure_t *out) {
    if (!out) return -1;
    oom_ensure_graph_node();
    if (__atomic_load_n(&g_pressure_level, __ATOMIC_ACQUIRE) == YAM_PRESSURE_NONE) {
        if (pmm_is_oom()) {
            __atomic_store_n(&g_pressure_level, YAM_PRESSURE_CRITICAL, __ATOMIC_RELEASE);
        } else if (pmm_is_low_memory()) {
            __atomic_store_n(&g_pressure_level, YAM_PRESSURE_LOW, __ATOMIC_RELEASE);
        }
    }
    task_t *cur = sched_current();
    yam_node_id_t cid = 0;
    if (cur) {
        for (u32 i = 0; i < OOM_MAX_PRESSURE_SUBS; i++) {
            if (g_pressure_subs[i].active && g_pressure_subs[i].pid == cur->id) {
                cid = g_pressure_subs[i].chan_id;
                break;
            }
        }
    }
    oom_fill_pressure_snapshot(out, cur ? cur->cgroup : NULL, cid);
    return 0;
}

static void oom_pressure_cb(mem_zone_type_t zone, u64 free_pages) {
    (void)zone; (void)free_pages;
    if (pmm_is_oom()) {
        __atomic_store_n(&g_pressure_level, YAM_PRESSURE_CRITICAL, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_pressure_seq, 1u, __ATOMIC_ACQ_REL);
        if (!percpu_is_ready() || this_cpu()->lock_depth == 0) {
            oom_notify_pressure(YAM_PRESSURE_CRITICAL, NULL);
            oom_kill_worst();
        }
    } else if (pmm_is_low_memory()) {
        __atomic_store_n(&g_pressure_level, YAM_PRESSURE_LOW, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_pressure_seq, 1u, __ATOMIC_ACQ_REL);
        if (!percpu_is_ready() || this_cpu()->lock_depth == 0) {
            oom_notify_pressure(YAM_PRESSURE_LOW, NULL);
        }
    }
}

void oom_init(void) {
    memset(g_pressure_subs, 0, sizeof(g_pressure_subs));
    g_mem_pressure_node = 0;
    g_pressure_level = YAM_PRESSURE_NONE;
    g_pressure_seq = 0;
    g_oom_kills = 0;
    spin_init_ranked(&g_oom_lock, LOCK_RANK_OOM, "oom_reaper");
    pmm_register_pressure_cb(oom_pressure_cb);
    kprintf_color(0xFF00FF88, "[OOM] Deterministic OOM Reaper + YAM_NODE_MEMORY channel ready\n");
}

i64 oom_score(void *task_ptr) {
    task_t *t = (task_t *)task_ptr;
    if (!t) return -1;
    if (t->id <= 2) return -1;  /* Never kill idle/init/system daemons */

    i64 score = (i64)t->rss_pages;
    if (t->mm && (i64)t->mm->rss_pages > score) {
        score = (i64)t->mm->rss_pages;
    }
    score += t->nice * 10;

    u64 age = this_cpu()->ticks - t->start_tick;
    if (age > 10000) score -= 100;

    if (t->ai_hint == AI_HINT_TRAINING) score += 200;
    if (t->ai_hint == AI_HINT_REALTIME) score -= 500;

    if (score < 0) score = 0;
    return score;
}

u64 oom_kill_cgroup(void *cg_ptr) {
    if (percpu_is_ready() && this_cpu()->lock_depth > 0) return 0;

    sched_oom_cand_t cands[64];
    u64 f = spin_lock_irqsave(&g_oom_lock);
    u32 nc = sched_snapshot_oom_candidates(cands, 64, (cgroup_t *)cg_ptr);
    if (nc == 0) {
        spin_unlock_irqrestore(&g_oom_lock, f);
        return 0;
    }

    int best_idx = -1;
    i64 best_score = -1;
    for (u32 i = 0; i < nc; i++) {
        if (cands[i].pid <= 2) continue;
        /* Protect kwritebackd / init-style kernel daemons */
        if (strcmp(cands[i].name, "kwritebackd") == 0 ||
            strcmp(cands[i].name, "init") == 0 ||
            strcmp(cands[i].name, "compositor") == 0) {
            continue;
        }
        i64 sc = (i64)(cands[i].rss_pages * 4ULL) + (i64)cands[i].nice * 10;
        if (sc < 1) sc = 1;
        if (best_idx < 0 || sc > best_score) {
            best_idx = (int)i;
            best_score = sc;
        }
    }

    if (best_idx < 0) {
        spin_unlock_irqrestore(&g_oom_lock, f);
        return 0;
    }

    u64 victim_pid = cands[best_idx].pid;
    cgroup_t *victim_cg = cands[best_idx].cgroup;
    u64 victim_rss = cands[best_idx].rss_pages;
    char victim_name[32];
    memcpy(victim_name, cands[best_idx].name, sizeof(victim_name));

    u64 killed = sched_oom_kill_target(victim_pid, (cgroup_t *)cg_ptr);
    if (killed > 0) {
        __atomic_fetch_add(&g_oom_kills, 1ULL, __ATOMIC_RELAXED);
        if (victim_cg) {
            __atomic_fetch_add(&victim_cg->oom_kills, 1u, __ATOMIC_RELAXED);
        }
    }
    spin_unlock_irqrestore(&g_oom_lock, f);

    if (killed > 0) {
        psi_record_stall(PSI_KIND_MEMORY, 10000ULL, true);
        kprintf_color(0xFFFF3333,
            "[OOM] Reaped pid=%lu ('%s') rss=%lu pages score=%ld cg='%s'\n",
            victim_pid, victim_name, victim_rss, best_score,
            victim_cg ? victim_cg->name : "root");
        return victim_pid;
    }
    return 0;
}

void oom_kill_worst(void) {
    u64 victim = oom_kill_cgroup(NULL);
    if (victim == 0) {
        kprintf_color(0xFFFF3333, "[OOM] No killable task found (Free: %lu KB / %lu KB)\n",
                      pmm_free_memory() / 1024, pmm_total_memory() / 1024);
    }
}

u64 oom_get_kills(void) {
    return __atomic_load_n(&g_oom_kills, __ATOMIC_RELAXED);
}

void oom_check(void) {
    if (pmm_is_oom()) oom_kill_worst();
}
