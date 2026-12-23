/* ============================================================================
 * YamKernel — POSIX pidfd (User-Space libc, Phase 6 t3)
 * ============================================================================ */
#ifndef _LIBC_SYS_PIDFD_H
#define _LIBC_SYS_PIDFD_H

#include <nexus/types.h>
#include "../../libyam/posix.h"

int pidfd_open(int pid, unsigned int flags);
int pidfd_send_signal(int pidfd, int sig, void *info, unsigned int flags);
int pidfd_getpid(int pidfd);

#endif /* _LIBC_SYS_PIDFD_H */
