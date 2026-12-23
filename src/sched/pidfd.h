/* ============================================================================
 * YamKernel — pidfd process descriptors (Phase 6 t3)
 * pidfd_open / pidfd_send_signal / pidfd_getpid with epoll wakeup on exit
 * and PID-reuse protection (pid + start_tick identity).
 * ============================================================================ */
#ifndef _SCHED_PIDFD_H
#define _SCHED_PIDFD_H

#include <nexus/types.h>
#include "../kernel/api/syscall.h"

void pidfd_notify_exit(u64 pid, i32 exit_code);
int  pidfd_open_kernel(u64 pid, u32 flags);
int  pidfd_send_signal_kernel(int fd, u32 sig, u32 flags);
i64  pidfd_getpid_kernel(int fd);

#endif
