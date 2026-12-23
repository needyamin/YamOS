/* ============================================================================
 * YamKernel — inotify file-event notification (Phase 6 t2)
 * ============================================================================ */
#ifndef _FS_INOTIFY_H
#define _FS_INOTIFY_H

#include <nexus/types.h>
#include "../kernel/api/syscall.h"

int  inotify_init1_kernel(u32 flags);
int  inotify_add_watch_kernel(int fd, const char *path, u32 mask);
int  inotify_rm_watch_kernel(int fd, i32 wd);

/* VFS hooks: object-self events and directory-child events. */
void inotify_notify_self(const char *abs_path, u32 mask, u32 cookie);
void inotify_notify_child(const char *dir_path, const char *name, u32 mask, u32 cookie);

#endif
