/* YamKernel — cgroup v2 (CPU/Memory/PID/IO quotas + PSI) v0.5.0 */
#ifndef _SCHED_CGROUP_H
#define _SCHED_CGROUP_H
#include <nexus/types.h>
#include "../kernel/api/syscall.h"

#define CGROUP_MAX      32
#define CGROUP_NAME_LEN 32

#define PSI_KIND_CPU    0
#define PSI_KIND_MEMORY 1
#define PSI_KIND_IO     2

struct task;

typedef struct cgroup {
    u32           id;
    char          name[CGROUP_NAME_LEN];
    struct cgroup *parent;

    /* CPU limits & throttling */
    u32           cpu_shares;           /* Relative CPU weight (default: 1024) */
    u64           cpu_quota_us;         /* Max CPU time per period (0 = unlimited) */
    u64           cpu_period_us;        /* Period length (default: 100000 = 100ms) */
    u64           cpu_used_us;          /* CPU time used in current period */
    u64           cpu_period_start_tick;/* PIT tick when current CPU period began */
    u64           cpu_throttled_until_tick; /* PIT tick until which group is throttled */
    u64           cpu_throttled_us;     /* Cumulative CPU throttled microseconds */
    u64           cpu_throttled_periods;/* Cumulative throttled period count */

    /* Memory limits & usage */
    u64           mem_high;             /* Soft high watermark bytes (0 = unlimited) */
    u64           mem_limit;            /* Hard max memory bytes (0 = unlimited) */
    u64           mem_usage;            /* Current memory usage bytes */
    u64           rss_pages;            /* Resident 4KiB pages charged to this group */
    u64           swap_pages;           /* Anonymous 4KiB pages swapped out by this group */

    /* PID limits */
    u32           pid_max;              /* Max number of tasks (0 = unlimited) */
    u32           pid_current;          /* Current task count */
    u32           oom_kills;            /* OOM kills recorded inside this cgroup */

    /* IO bandwidth limits */
    u64           io_max_bps;           /* Max IO bytes/sec (0 = unlimited) */
    u64           io_window_bytes;      /* IO bytes transferred in current 1s window */
    u64           io_window_start_tick; /* PIT tick when 1s IO window started */

    bool          active;
} cgroup_t;

void      cgroup_init(void);
cgroup_t *cgroup_root(void);
cgroup_t *cgroup_get_by_id(u32 id);
cgroup_t *cgroup_find_by_name(const char *name);
cgroup_t *cgroup_create(const char *name, cgroup_t *parent);
void      cgroup_destroy(cgroup_t *cg);
bool      cgroup_set_limits(cgroup_t *cg, const yam_cgroup_cfg_t *cfg);
void      cgroup_get_stats(cgroup_t *cg, yam_cgroup_stats_t *out);
i64       cgroup_attach_task(u32 cg_id, u64 pid);

bool      cgroup_charge_memory(cgroup_t *cg, u64 bytes);
void      cgroup_uncharge_memory(cgroup_t *cg, u64 bytes);
void      cgroup_charge_rss(cgroup_t *cg, i64 delta_pages);
bool      cgroup_over_high(cgroup_t *cg);

bool      cgroup_can_fork(cgroup_t *cg);
bool      cgroup_on_fork_attach(cgroup_t *cg);
void      cgroup_on_exit_detach(cgroup_t *cg);

bool      cgroup_account_cpu(cgroup_t *cg, u64 delta_us, u64 *throttle_until_tick);
bool      cgroup_is_throttled(cgroup_t *cg, u64 *until_tick);
void      cgroup_charge_io(cgroup_t *cg, u64 bytes);

/* Pressure Stall Information (PSI) */
void      psi_record_stall(int kind, u64 delta_us, bool is_full);
void      cgroup_tick_psi(void);
void      psi_get_info(yam_psi_info_t *out);
usize     psi_format_proc(int kind, char *buf, usize cap);

void      cgroup_print_stats(void);

#endif
