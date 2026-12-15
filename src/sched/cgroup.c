/* YamKernel — cgroup v2 (CPU/Memory/PID/IO quotas + PSI) v0.5.0 */
#include "cgroup.h"
#include "sched.h"
#include "../mem/vmm.h"
#include "../drivers/timer/pit.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"

static cgroup_t cgroups[CGROUP_MAX];
static u32 next_cg_id = 1;
static spinlock_t g_cgroup_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_CGROUP, "cgroup");

typedef struct {
    u64 some_total_us;
    u64 full_total_us;
    u64 window_some_us;
    u64 window_full_us;
    u32 some_avg10;
    u32 some_avg60;
    u32 some_avg300;
    u32 full_avg10;
    u32 full_avg60;
    u32 full_avg300;
} psi_metric_t;

static psi_metric_t g_psi[3];
static u64 g_psi_last_tick = 0;

/* PIT runs at 100 Hz -> 1 tick = 10,000 us */
#define CGROUP_US_PER_TICK 10000ULL

static u32 psi_ewma(u32 prev, u32 sample, u32 weight) {
    return (u32)(((u64)prev * (weight - 1u) + (u64)sample + (weight / 2u)) / weight);
}

void psi_record_stall(int kind, u64 delta_us, bool is_full) {
    if (kind < 0 || kind > 2 || delta_us == 0) return;
    psi_metric_t *m = &g_psi[kind];
    __atomic_fetch_add(&m->some_total_us, delta_us, __ATOMIC_RELAXED);
    __atomic_fetch_add(&m->window_some_us, delta_us, __ATOMIC_RELAXED);
    if (is_full) {
        __atomic_fetch_add(&m->full_total_us, delta_us, __ATOMIC_RELAXED);
        __atomic_fetch_add(&m->window_full_us, delta_us, __ATOMIC_RELAXED);
    }
}

void cgroup_tick_psi(void) {
    u64 now = pit_get_ticks();
    u64 last = __atomic_load_n(&g_psi_last_tick, __ATOMIC_RELAXED);
    if (now < last + 100ULL) return;
    if (!__atomic_compare_exchange_n(&g_psi_last_tick, &last, now, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        return;
    }

    for (int k = 0; k < 3; k++) {
        psi_metric_t *m = &g_psi[k];
        u64 w_some = __atomic_exchange_n(&m->window_some_us, 0, __ATOMIC_ACQ_REL);
        u64 w_full = __atomic_exchange_n(&m->window_full_us, 0, __ATOMIC_ACQ_REL);

        u64 pct_some = (w_some * 10000ULL) / 1000000ULL;
        if (pct_some > 10000ULL) pct_some = 10000ULL;
        u64 pct_full = (w_full * 10000ULL) / 1000000ULL;
        if (pct_full > 10000ULL) pct_full = 10000ULL;

        m->some_avg10  = psi_ewma(m->some_avg10,  (u32)pct_some, 10u);
        m->some_avg60  = psi_ewma(m->some_avg60,  (u32)pct_some, 60u);
        m->some_avg300 = psi_ewma(m->some_avg300, (u32)pct_some, 300u);
        m->full_avg10  = psi_ewma(m->full_avg10,  (u32)pct_full, 10u);
        m->full_avg60  = psi_ewma(m->full_avg60,  (u32)pct_full, 60u);
        m->full_avg300 = psi_ewma(m->full_avg300, (u32)pct_full, 300u);
    }
}

void psi_get_info(yam_psi_info_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->cpu_some_us   = __atomic_load_n(&g_psi[PSI_KIND_CPU].some_total_us, __ATOMIC_RELAXED);
    out->cpu_full_us   = __atomic_load_n(&g_psi[PSI_KIND_CPU].full_total_us, __ATOMIC_RELAXED);
    out->mem_some_us   = __atomic_load_n(&g_psi[PSI_KIND_MEMORY].some_total_us, __ATOMIC_RELAXED);
    out->mem_full_us   = __atomic_load_n(&g_psi[PSI_KIND_MEMORY].full_total_us, __ATOMIC_RELAXED);
    out->io_some_us    = __atomic_load_n(&g_psi[PSI_KIND_IO].some_total_us, __ATOMIC_RELAXED);
    out->io_full_us    = __atomic_load_n(&g_psi[PSI_KIND_IO].full_total_us, __ATOMIC_RELAXED);
    out->cpu_some_avg10 = g_psi[PSI_KIND_CPU].some_avg10;
    out->mem_some_avg10 = g_psi[PSI_KIND_MEMORY].some_avg10;
    out->io_some_avg10  = g_psi[PSI_KIND_IO].some_avg10;
}

usize psi_format_proc(int kind, char *buf, usize cap) {
    if (!buf || cap == 0 || kind < 0 || kind > 2) return 0;
    psi_metric_t *m = &g_psi[kind];
    u64 some_tot = __atomic_load_n(&m->some_total_us, __ATOMIC_RELAXED);
    u64 full_tot = __atomic_load_n(&m->full_total_us, __ATOMIC_RELAXED);
    /* Include uncommitted window stall into instantaneous avg10 estimate if window active */
    u32 s10 = m->some_avg10;
    u64 w_some = __atomic_load_n(&m->window_some_us, __ATOMIC_RELAXED);
    if (s10 == 0 && w_some > 0) {
        u64 est = (w_some * 10000ULL) / 1000000ULL;
        if (est > 10000ULL) est = 10000ULL;
        s10 = psi_ewma(0, (u32)est, 10u);
    }
    int n = ksnprintf(buf, cap,
        "some avg10=%u.%02u avg60=%u.%02u avg300=%u.%02u total=%lu\n"
        "full avg10=%u.%02u avg60=%u.%02u avg300=%u.%02u total=%lu\n",
        s10 / 100u, s10 % 100u,
        m->some_avg60 / 100u, m->some_avg60 % 100u,
        m->some_avg300 / 100u, m->some_avg300 % 100u,
        some_tot,
        m->full_avg10 / 100u, m->full_avg10 % 100u,
        m->full_avg60 / 100u, m->full_avg60 % 100u,
        m->full_avg300 / 100u, m->full_avg300 % 100u,
        full_tot);
    return (n > 0) ? (usize)n : 0;
}

void cgroup_init(void) {
    memset(cgroups, 0, sizeof(cgroups));
    memset(g_psi, 0, sizeof(g_psi));
    g_psi_last_tick = pit_get_ticks();
    spin_init_ranked(&g_cgroup_lock, LOCK_RANK_CGROUP, "cgroup");
    /* Create root cgroup */
    cgroups[0].id = 0;
    cgroups[0].active = true;
    cgroups[0].cpu_shares = 1024;
    cgroups[0].cpu_period_us = 100000;
    cgroups[0].cpu_period_start_tick = g_psi_last_tick;
    cgroups[0].io_window_start_tick = g_psi_last_tick;
    const char *n = "root";
    for (int i = 0; n[i] && i < CGROUP_NAME_LEN - 1; i++) cgroups[0].name[i] = n[i];
    kprintf_color(0xFF00FF88, "[CGROUP] v2 + PSI initialized (max %d groups)\n", CGROUP_MAX);
}

cgroup_t *cgroup_root(void) {
    return &cgroups[0];
}

cgroup_t *cgroup_get_by_id(u32 id) {
    for (int i = 0; i < CGROUP_MAX; i++) {
        if (cgroups[i].active && cgroups[i].id == id) return &cgroups[i];
    }
    return NULL;
}

cgroup_t *cgroup_find_by_name(const char *name) {
    if (!name || !name[0]) return NULL;
    for (int i = 0; i < CGROUP_MAX; i++) {
        if (cgroups[i].active && strcmp(cgroups[i].name, name) == 0) return &cgroups[i];
    }
    return NULL;
}

cgroup_t *cgroup_create(const char *name, cgroup_t *parent) {
    u64 f = spin_lock_irqsave(&g_cgroup_lock);
    u64 now = pit_get_ticks();
    for (int i = 1; i < CGROUP_MAX; i++) {
        if (!cgroups[i].active) {
            memset(&cgroups[i], 0, sizeof(cgroups[i]));
            cgroups[i].id = next_cg_id++;
            cgroups[i].parent = parent ? parent : &cgroups[0];
            cgroups[i].active = true;
            cgroups[i].cpu_shares = 1024;
            cgroups[i].cpu_period_us = 100000;
            cgroups[i].cpu_period_start_tick = now;
            cgroups[i].io_window_start_tick = now;
            if (name) {
                for (int j = 0; name[j] && j < CGROUP_NAME_LEN - 1; j++)
                    cgroups[i].name[j] = name[j];
            }
            spin_unlock_irqrestore(&g_cgroup_lock, f);
            return &cgroups[i];
        }
    }
    spin_unlock_irqrestore(&g_cgroup_lock, f);
    return NULL;
}

void cgroup_destroy(cgroup_t *cg) {
    if (!cg || cg->id == 0) return;
    u64 f = spin_lock_irqsave(&g_cgroup_lock);
    /* Only reset if active and not root */
    if (cg != &cgroups[0]) {
        memset(cg, 0, sizeof(*cg));
    }
    spin_unlock_irqrestore(&g_cgroup_lock, f);
}

bool cgroup_set_limits(cgroup_t *cg, const yam_cgroup_cfg_t *cfg) {
    if (!cg || !cfg || !cg->active) return false;
    u64 f = spin_lock_irqsave(&g_cgroup_lock);
    cg->mem_high = cfg->mem_high;
    cg->mem_limit = cfg->mem_limit;
    cg->cpu_quota_us = cfg->cpu_quota_us;
    cg->cpu_period_us = cfg->cpu_period_us ? cfg->cpu_period_us : 100000ULL;
    cg->io_max_bps = cfg->io_max_bps;
    cg->pid_max = cfg->pid_max;
    if (cfg->cpu_shares > 0) cg->cpu_shares = cfg->cpu_shares;
    spin_unlock_irqrestore(&g_cgroup_lock, f);
    return true;
}

void cgroup_get_stats(cgroup_t *cg, yam_cgroup_stats_t *out) {
    if (!cg || !out) return;
    memset(out, 0, sizeof(*out));
    out->id = cg->id;
    out->pid_current = __atomic_load_n(&cg->pid_current, __ATOMIC_RELAXED);
    out->pid_max = cg->pid_max;
    out->oom_kills = __atomic_load_n(&cg->oom_kills, __ATOMIC_RELAXED);
    out->mem_usage = __atomic_load_n(&cg->mem_usage, __ATOMIC_RELAXED);
    out->mem_high = cg->mem_high;
    out->mem_limit = cg->mem_limit;
    out->rss_pages = __atomic_load_n(&cg->rss_pages, __ATOMIC_RELAXED);
    out->cpu_quota_us = cg->cpu_quota_us;
    out->cpu_period_us = cg->cpu_period_us;
    out->cpu_used_us = __atomic_load_n(&cg->cpu_used_us, __ATOMIC_RELAXED);
    out->cpu_throttled_us = __atomic_load_n(&cg->cpu_throttled_us, __ATOMIC_RELAXED);
    out->cpu_throttled_periods = __atomic_load_n(&cg->cpu_throttled_periods, __ATOMIC_RELAXED);
    out->io_max_bps = cg->io_max_bps;
    out->io_window_bytes = __atomic_load_n(&cg->io_window_bytes, __ATOMIC_RELAXED);
}

i64 cgroup_attach_task(u32 cg_id, u64 pid) {
    cgroup_t *target_cg = cgroup_get_by_id(cg_id);
    if (!target_cg) return -1;
    task_t *t = (pid == 0) ? sched_current() : sched_find_task_by_pid(pid);
    if (!t) return -1;

    cgroup_t *old_cg = t->cgroup ? t->cgroup : &cgroups[0];
    if (old_cg == target_cg) return 0;

    if (!cgroup_on_fork_attach(target_cg)) return -1;

    /* Move resident pages accounting from old cgroup to new cgroup */
    u64 pages = __atomic_load_n(&t->rss_pages, __ATOMIC_RELAXED);
    if (pages > 0) {
        u64 bytes = pages * 4096ULL;
        if (!cgroup_charge_memory(target_cg, bytes)) {
            cgroup_on_exit_detach(target_cg);
            return -1;
        }
        cgroup_charge_rss(target_cg, (i64)pages);
        cgroup_uncharge_memory(old_cg, bytes);
        cgroup_charge_rss(old_cg, -(i64)pages);
    }

    if (t->mm) {
        vmm_mm_lock(t->mm);
        cgroup_t *mm_old = t->mm->owner_cg ? t->mm->owner_cg : &cgroups[0];
        u64 mm_pages = __atomic_load_n(&t->mm->rss_pages, __ATOMIC_RELAXED);
        if (mm_old != target_cg && mm_pages > 0 && pages == 0) {
            u64 bytes = mm_pages * 4096ULL;
            if (cgroup_charge_memory(target_cg, bytes)) {
                cgroup_charge_rss(target_cg, (i64)mm_pages);
                cgroup_uncharge_memory(mm_old, bytes);
                cgroup_charge_rss(mm_old, -(i64)mm_pages);
            }
        }
        t->mm->owner_cg = target_cg;
        vmm_mm_unlock(t->mm);
    }

    t->cgroup = target_cg;
    cgroup_on_exit_detach(old_cg);
    return 0;
}

bool cgroup_charge_memory(cgroup_t *cg, u64 bytes) {
    if (!cg) return true;
    for (;;) {
        u64 cur = __atomic_load_n(&cg->mem_usage, __ATOMIC_ACQUIRE);
        if (cg->mem_limit > 0 && cur + bytes > cg->mem_limit) return false;
        if (__atomic_compare_exchange_n(&cg->mem_usage, &cur, cur + bytes, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return true;
        }
    }
}

void cgroup_uncharge_memory(cgroup_t *cg, u64 bytes) {
    if (!cg) return;
    for (;;) {
        u64 cur = __atomic_load_n(&cg->mem_usage, __ATOMIC_ACQUIRE);
        u64 next = (cur >= bytes) ? (cur - bytes) : 0;
        if (__atomic_compare_exchange_n(&cg->mem_usage, &cur, next, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return;
        }
    }
}

void cgroup_charge_rss(cgroup_t *cg, i64 delta_pages) {
    if (!cg || delta_pages == 0) return;
    if (delta_pages > 0) {
        __atomic_fetch_add(&cg->rss_pages, (u64)delta_pages, __ATOMIC_RELAXED);
    } else {
        u64 sub = (u64)(-delta_pages);
        for (;;) {
            u64 cur = __atomic_load_n(&cg->rss_pages, __ATOMIC_ACQUIRE);
            u64 next = (cur >= sub) ? (cur - sub) : 0;
            if (__atomic_compare_exchange_n(&cg->rss_pages, &cur, next, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return;
            }
        }
    }
}

bool cgroup_over_high(cgroup_t *cg) {
    if (!cg || cg->mem_high == 0) return false;
    return __atomic_load_n(&cg->mem_usage, __ATOMIC_RELAXED) > cg->mem_high;
}

bool cgroup_can_fork(cgroup_t *cg) {
    for (cgroup_t *c = cg; c; c = c->parent) {
        if (c->pid_max > 0 && __atomic_load_n(&c->pid_current, __ATOMIC_ACQUIRE) >= c->pid_max)
            return false;
    }
    return true;
}

bool cgroup_on_fork_attach(cgroup_t *cg) {
    if (!cg) return true;
    for (;;) {
        u32 cur = __atomic_load_n(&cg->pid_current, __ATOMIC_ACQUIRE);
        if (cg->pid_max > 0 && cur >= cg->pid_max) return false;
        if (__atomic_compare_exchange_n(&cg->pid_current, &cur, cur + 1u, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return true;
        }
    }
}

void cgroup_on_exit_detach(cgroup_t *cg) {
    if (!cg) return;
    for (;;) {
        u32 cur = __atomic_load_n(&cg->pid_current, __ATOMIC_ACQUIRE);
        if (cur == 0) return;
        if (__atomic_compare_exchange_n(&cg->pid_current, &cur, cur - 1u, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            return;
        }
    }
}

bool cgroup_account_cpu(cgroup_t *cg, u64 delta_us, u64 *throttle_until_tick) {
    if (!cg || cg->cpu_quota_us == 0) return false;
    u64 now = pit_get_ticks();
    u64 period_us = cg->cpu_period_us ? cg->cpu_period_us : 100000ULL;
    u64 period_ticks = (period_us + CGROUP_US_PER_TICK - 1ULL) / CGROUP_US_PER_TICK;
    if (period_ticks == 0) period_ticks = 1;

    u64 start = __atomic_load_n(&cg->cpu_period_start_tick, __ATOMIC_ACQUIRE);
    if (now >= start + period_ticks) {
        if (__atomic_compare_exchange_n(&cg->cpu_period_start_tick, &start, now, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&cg->cpu_used_us, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&cg->cpu_throttled_until_tick, 0, __ATOMIC_RELEASE);
            start = now;
        } else {
            start = __atomic_load_n(&cg->cpu_period_start_tick, __ATOMIC_RELAXED);
        }
    }

    u64 used = __atomic_add_fetch(&cg->cpu_used_us, delta_us, __ATOMIC_RELAXED);
    if (used > cg->cpu_quota_us) {
        u64 end_tick = start + period_ticks;
        if (end_tick <= now) end_tick = now + 1ULL;
        u64 prev_until = __atomic_exchange_n(&cg->cpu_throttled_until_tick, end_tick, __ATOMIC_ACQ_REL);
        if (prev_until < end_tick) {
            __atomic_fetch_add(&cg->cpu_throttled_periods, 1ULL, __ATOMIC_RELAXED);
        }
        __atomic_fetch_add(&cg->cpu_throttled_us, delta_us, __ATOMIC_RELAXED);
        psi_record_stall(PSI_KIND_CPU, delta_us, false);
        if (throttle_until_tick) *throttle_until_tick = end_tick;
        return true;
    }
    return false;
}

bool cgroup_is_throttled(cgroup_t *cg, u64 *until_tick) {
    if (!cg || cg->cpu_quota_us == 0) return false;
    u64 now = pit_get_ticks();
    u64 period_us = cg->cpu_period_us ? cg->cpu_period_us : 100000ULL;
    u64 period_ticks = (period_us + CGROUP_US_PER_TICK - 1ULL) / CGROUP_US_PER_TICK;
    if (period_ticks == 0) period_ticks = 1;

    u64 start = __atomic_load_n(&cg->cpu_period_start_tick, __ATOMIC_ACQUIRE);
    if (now >= start + period_ticks) {
        if (__atomic_compare_exchange_n(&cg->cpu_period_start_tick, &start, now, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&cg->cpu_used_us, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&cg->cpu_throttled_until_tick, 0, __ATOMIC_RELEASE);
        }
        return false;
    }
    u64 end_tick = __atomic_load_n(&cg->cpu_throttled_until_tick, __ATOMIC_RELAXED);
    if (end_tick > now) {
        if (until_tick) *until_tick = end_tick;
        return true;
    }
    return false;
}

void cgroup_charge_io(cgroup_t *cg, u64 bytes) {
    if (!cg || cg->io_max_bps == 0 || bytes == 0) return;
    for (;;) {
        u64 now = pit_get_ticks();
        u64 start = __atomic_load_n(&cg->io_window_start_tick, __ATOMIC_ACQUIRE);
        if (now >= start + 100ULL) {
            if (__atomic_compare_exchange_n(&cg->io_window_start_tick, &start, now, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                __atomic_store_n(&cg->io_window_bytes, 0, __ATOMIC_RELEASE);
                start = now;
            }
        }
        u64 cur = __atomic_load_n(&cg->io_window_bytes, __ATOMIC_ACQUIRE);
        if (cur + bytes <= cg->io_max_bps || cur == 0) {
            if (__atomic_compare_exchange_n(&cg->io_window_bytes, &cur, cur + bytes, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return;
            }
            continue;
        }
        /* Window exhausted: throttle task until 1s window rolls over and record IO PSI */
        u64 end_tick = start + 100ULL;
        if (end_tick <= now) end_tick = now + 1ULL;
        u64 stall_us = (end_tick - now) * CGROUP_US_PER_TICK;
        psi_record_stall(PSI_KIND_IO, stall_us, false);
        sched_sleep_until(end_tick);
    }
}

void cgroup_print_stats(void) {
    kprintf_color(0xFF00DDFF, "\n[CGROUP] === Resource Groups ===\n");
    for (int i = 0; i < CGROUP_MAX; i++) {
        if (!cgroups[i].active) continue;
        kprintf("  [%u] '%s' cpu_shares=%u mem=%lu/%lu(hi=%lu) pids=%u/%u thr=%luus oom=%u\n",
                cgroups[i].id, cgroups[i].name, cgroups[i].cpu_shares,
                cgroups[i].mem_usage, cgroups[i].mem_limit, cgroups[i].mem_high,
                cgroups[i].pid_current, cgroups[i].pid_max,
                cgroups[i].cpu_throttled_us, cgroups[i].oom_kills);
    }
}
