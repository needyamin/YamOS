#ifndef _LIBC_FCNTL_H
#define _LIBC_FCNTL_H

#include <stdarg.h>
#include "../libyam/syscall.h"
#include "errno.h"

#define O_RDONLY   0x0000
#define O_WRONLY   0x0001
#define O_RDWR     0x0002
#define O_CREAT    0x0040
#define O_EXCL     0x0080
#define O_TRUNC    0x0200
#define O_APPEND   0x0400
#define O_NONBLOCK 0x0800
#define O_NOFOLLOW 0x1000
#define O_DIRECTORY 0x2000
#define O_DIRECT   0x4000
#define O_CLOEXEC  0x8000

#define F_GETFD 1
#define F_SETFD 2
#define F_GETFL 3
#define F_SETFL 4
#define F_GETLK  5
#define F_SETLK  6
#define F_SETLKW 7
#define FD_CLOEXEC 1

#define F_RDLCK 0
#define F_WRLCK 1
#define F_UNLCK 2

#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8

struct flock {
    short l_type;
    short l_whence;
    int   _pad;
    long  l_start;
    long  l_len;
    long  l_pid;
};

static inline int flock(int fd, int operation) {
    return (int)__yam_errno_ret((long)syscall2(SYS_FLOCK, (u64)fd, (u64)operation));
}

static inline int fcntl(int fd, int cmd, ...) {
    u64 arg = 0;
    va_list ap;
    va_start(ap, cmd);
    if (cmd == F_SETFD || cmd == F_SETFL) {
        arg = (u64)va_arg(ap, int);
    } else if (cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW) {
        arg = (u64)va_arg(ap, void *);
    }
    va_end(ap);
    return (int)__yam_errno_ret((long)syscall3(SYS_FCNTL, (u64)fd, (u64)cmd, arg));
}

#endif
