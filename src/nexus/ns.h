/* ============================================================================
 * YamKernel — Kernel Namespaces for YamPods (PID, Mount, Net, IPC, UTS, User)
 * ============================================================================ */
#ifndef _NEXUS_NS_H
#define _NEXUS_NS_H

#include <nexus/types.h>
#include "../kernel/api/syscall.h"

#define YAM_MAX_NAMESPACES 32

void yam_ns_init(void);
u64  yam_ns_alloc_vpid(u32 pid_ns_id);
i64  yam_ns_ctl(u32 op, yam_ns_arg_t *arg);
void yam_ns_get_uts_hostname(u32 uts_ns_id, char *out, usize cap);
void yam_ns_set_uts_hostname(u32 uts_ns_id, const char *name);

#endif /* _NEXUS_NS_H */
