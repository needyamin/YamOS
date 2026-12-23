/* ============================================================================
 * YamKernel — pidfd process descriptors (Phase 6 t3)
 * ============================================================================ */
#include "pidfd.h"
#include "sched.h"
#include "../fs/vfs.h"
#include "../fs/poll.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../mem/heap.h"
#include <nexus/errno.h>

typedef struct pidfd_obj {
    struct pidfd_obj *next;
    u64      pid;
    u64      start_tick;
    bool     exited;
    bool     nonblock;
    i32      exit_code;
    file_t  *file;
} pidfd_obj_t;

static pidfd_obj_t *g_pidfd_list = NULL;
static spinlock_t g_pidfd_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_FILES, "pidfd");

static int pidfd_poll(file_t *file) {
    pidfd_obj_t *obj = (pidfd_obj_t *)file->private_data;
    if (!obj) return 0;
    if (__atomic_load_n(&obj->exited, __ATOMIC_ACQUIRE)) return POLLIN;
    return 0;
}

static isize pidfd_read(file_t *file, void *buf, usize count) {
    (void)file; (void)buf; (void)count;
    return -EINVAL;
}

static isize pidfd_write(file_t *file, const void *buf, usize count) {
    (void)file; (void)buf; (void)count;
    return -EINVAL;
}

static int pidfd_close(file_t *file) {
    pidfd_obj_t *obj = (pidfd_obj_t *)file->private_data;
    if (!obj) return 0;
    u64 fl = spin_lock_irqsave(&g_pidfd_lock);
    pidfd_obj_t **pp = &g_pidfd_list;
    while (*pp) {
        if (*pp == obj) { *pp = obj->next; break; }
        pp = &(*pp)->next;
    }
    spin_unlock_irqrestore(&g_pidfd_lock, fl);
    obj->file = NULL;
    kfree(obj);
    file->private_data = NULL;
    return 0;
}

static file_operations_t g_pidfd_fops = {
    .read = pidfd_read,
    .write = pidfd_write,
    .mmap = NULL,
    .poll = pidfd_poll,
    .close = pidfd_close,
};

void pidfd_notify_exit(u64 pid, i32 exit_code) {
    file_t *wake[16];
    int nwake = 0;
    u64 fl = spin_lock_irqsave(&g_pidfd_lock);
    for (pidfd_obj_t *o = g_pidfd_list; o; o = o->next) {
        if (o->pid != pid || o->exited) continue;
        o->exited = true;
        o->exit_code = exit_code;
        if (o->file && nwake < 16) wake[nwake++] = o->file;
    }
    spin_unlock_irqrestore(&g_pidfd_lock, fl);
    for (int i = 0; i < nwake; i++) {
        epoll_notify_file(wake[i], POLLIN);
    }
}

int pidfd_open_kernel(u64 pid, u32 flags) {
    if (pid == 0) return -EINVAL;
    task_t *t = sched_find_task_by_pid(pid);
    if (!t) return -ESRCH;
    if (t->state == TASK_ZOMBIE || t->state == TASK_DEAD) return -ESRCH;

    pidfd_obj_t *obj = (pidfd_obj_t *)kmalloc(sizeof(*obj));
    if (!obj) return -ENOMEM;
    memset(obj, 0, sizeof(*obj));
    obj->pid = pid;
    obj->start_tick = t->start_tick;
    obj->nonblock = (flags & YAM_PIDFD_NONBLOCK) != 0;

    file_t *f = vfs_file_alloc();
    if (!f) { kfree(obj); return -ENOMEM; }
    f->fops = &g_pidfd_fops;
    f->private_data = obj;
    f->ref_count = 1;
    f->mount_idx = -1;
    strncpy(f->path, "anon_inode:[pidfd]", sizeof(f->path) - 1);
    obj->file = f;

    int fd = fd_alloc(f);
    if (fd < 0) {
        obj->file = NULL;
        vfs_file_release(f);
        return -EMFILE;
    }

    u64 fl = spin_lock_irqsave(&g_pidfd_lock);
    obj->next = g_pidfd_list;
    g_pidfd_list = obj;
    spin_unlock_irqrestore(&g_pidfd_lock, fl);
    if (flags & YAM_PIDFD_CLOEXEC) fd_set_flags(fd, 1u);
    return fd;
}

int pidfd_send_signal_kernel(int fd, u32 sig, u32 flags) {
    (void)flags;
    if (sig >= SIG_MAX) return -EINVAL;
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    if (f->fops != &g_pidfd_fops || !f->private_data) {
        vfs_file_release(f);
        return -EBADF;
    }
    pidfd_obj_t *obj = (pidfd_obj_t *)f->private_data;
    if (__atomic_load_n(&obj->exited, __ATOMIC_ACQUIRE)) {
        vfs_file_release(f);
        return -ESRCH;
    }
    task_t *t = sched_find_task_by_pid(obj->pid);
    if (!t || t->start_tick != obj->start_tick ||
        t->state == TASK_ZOMBIE || t->state == TASK_DEAD) {
        vfs_file_release(f);
        return -ESRCH;
    }
    u64 pid = obj->pid;
    vfs_file_release(f);
    if (sig == 0) return 0;
    sched_send_signal(pid, sig);
    return 0;
}

i64 pidfd_getpid_kernel(int fd) {
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    if (f->fops != &g_pidfd_fops || !f->private_data) {
        vfs_file_release(f);
        return -EBADF;
    }
    pidfd_obj_t *obj = (pidfd_obj_t *)f->private_data;
    i64 pid = (i64)obj->pid;
    vfs_file_release(f);
    return pid;
}
