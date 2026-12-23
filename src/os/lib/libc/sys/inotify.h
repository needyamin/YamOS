/* ============================================================================
 * YamKernel — POSIX inotify (User-Space libc, Phase 6 t2)
 * ============================================================================ */
#ifndef _LIBC_SYS_INOTIFY_H
#define _LIBC_SYS_INOTIFY_H

#include <nexus/types.h>
#include "../../libyam/posix.h"

#define IN_ACCESS        YAM_IN_ACCESS
#define IN_MODIFY        YAM_IN_MODIFY
#define IN_ATTRIB        YAM_IN_ATTRIB
#define IN_CLOSE_WRITE   YAM_IN_CLOSE_WRITE
#define IN_CLOSE_NOWRITE YAM_IN_CLOSE_NOWRITE
#define IN_OPEN          YAM_IN_OPEN
#define IN_MOVED_FROM    YAM_IN_MOVED_FROM
#define IN_MOVED_TO      YAM_IN_MOVED_TO
#define IN_CREATE        YAM_IN_CREATE
#define IN_DELETE        YAM_IN_DELETE
#define IN_DELETE_SELF   YAM_IN_DELETE_SELF
#define IN_MOVE_SELF     YAM_IN_MOVE_SELF
#define IN_UNMOUNT       YAM_IN_UNMOUNT
#define IN_Q_OVERFLOW    YAM_IN_Q_OVERFLOW
#define IN_IGNORED       YAM_IN_IGNORED
#define IN_ONLYDIR       YAM_IN_ONLYDIR
#define IN_DONT_FOLLOW   YAM_IN_DONT_FOLLOW
#define IN_EXCL_UNLINK   YAM_IN_EXCL_UNLINK
#define IN_MASK_ADD      YAM_IN_MASK_ADD
#define IN_ISDIR         YAM_IN_ISDIR
#define IN_ONESHOT       YAM_IN_ONESHOT
#define IN_ALL_EVENTS    YAM_IN_ALL_EVENTS
#define IN_NONBLOCK      YAM_IN_NONBLOCK
#define IN_CLOEXEC       YAM_IN_CLOEXEC

struct inotify_event {
    int          wd;
    unsigned int mask;
    unsigned int cookie;
    unsigned int len;
    char         name[];
};

int inotify_init(void);
int inotify_init1(int flags);
int inotify_add_watch(int fd, const char *pathname, unsigned int mask);
int inotify_rm_watch(int fd, int wd);

#endif /* _LIBC_SYS_INOTIFY_H */
