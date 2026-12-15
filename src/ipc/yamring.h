/* ============================================================================
 * YamKernel — YamRing (io_uring-style Shared SQE/CQE Async Ring) + sendfile
 * ============================================================================ */
#ifndef _IPC_YAMRING_H
#define _IPC_YAMRING_H

#include <nexus/types.h>
#include "../kernel/api/syscall.h"

void yamring_init(void);
i64  sys_yamring_setup(u32 entries, u64 uparams);
i64  sys_yamring_enter(int ring_fd, u32 to_submit, u32 min_complete, u32 flags);
i64  sys_yamring_ctl(int ring_fd, u32 op, u64 arg, u32 nr_args);
i64  sys_sendfile(int out_fd, int in_fd, u64 uoffset, usize count);

#endif /* _IPC_YAMRING_H */
