/* YamKernel — OOM Killer & Memory Pressure Signaling v0.5.0 */
#ifndef _MEM_OOM_H
#define _MEM_OOM_H
#include <nexus/types.h>
#include "../kernel/api/syscall.h"

void oom_init(void);
void oom_check(void);              /* Called when memory pressure detected */
i64  oom_score(void *task);        /* Score a task (higher = more likely to kill) */
void oom_kill_worst(void);         /* Kill the highest-scoring task */
u64  oom_kill_cgroup(void *cg);    /* Deterministic cgroup-scoped OOM reaper */
u64  oom_get_kills(void);

/* Kernel <-> User (YamGC 3.0 / YAM_NODE_MEMORY) pressure channel */
void oom_notify_pressure(u32 level, void *cg);
i64  oom_subscribe_pressure(u64 *chan_id_out);
i64  oom_poll_pressure(yam_mem_pressure_t *out);
void oom_inject_pressure(u32 level);
#endif
