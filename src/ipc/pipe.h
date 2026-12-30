/* ============================================================================
 * YamKernel — Anonymous Pipe (POSIX IPC)
 * Unidirectional byte stream between two file descriptors.
 * ============================================================================ */
#ifndef _IPC_PIPE_H
#define _IPC_PIPE_H

#include <nexus/types.h>
#include "../sched/wait.h"
#include "../lib/spinlock.h"

#define PIPE_BUF_SIZE   4096

typedef struct pipe {
    u8           *buf;              /* Lazy-allocated 4 KiB ring buffer page */
    usize         read_pos;
    usize         write_pos;
    usize         count;
    spinlock_t    lock;
    wait_queue_t  readers;
    wait_queue_t  writers;
    u32           readers_open;     /* ref count of read-end FDs */
    u32           writers_open;     /* ref count of write-end FDs */
} pipe_t;

/* Create a pipe: returns 0 on success, sets fds[0] = read-end, fds[1] = write-end */
int sys_pipe(int fds[2]);

/* Named FIFO (POSIX mkfifo) backed by shared pipe_t ring buffers */
int  fifo_create(const char *canon_path, u32 mode, u32 uid, u32 gid);
bool fifo_stat(const char *canon_path, u32 *mode_out, u32 *uid_out, u32 *gid_out, u64 *ino_out);
bool fifo_exists(const char *canon_path);
int  fifo_open(const char *canon_path, u32 open_flags);
int  fifo_unlink(const char *canon_path);

/* Kernel pipe object lifetime counters */
void pipe_get_object_stats(u64 *allocs, u64 *frees);

#endif /* _IPC_PIPE_H */
