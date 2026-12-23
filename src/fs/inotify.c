/* ============================================================================
 * YamKernel — inotify file-event notification (Phase 6 t2)
 * pollable event queues, epoll wakeups, IN_Q_OVERFLOW reporting.
 * ============================================================================ */
#include "inotify.h"
#include "vfs.h"
#include "poll.h"
#include "../sched/wait.h"
#include "../lib/spinlock.h"
#include "../lib/string.h"
#include "../mem/heap.h"
#include <nexus/errno.h>

#define INOTIFY_MAX_INSTANCES 32
#define INOTIFY_MAX_WATCHES   256
#define INOTIFY_Q_SLOTS       64
#define INOTIFY_NAME_MAX      64
#define VFS_O_NONBLOCK        0x0800u
#define VFS_O_CLOEXEC         0x8000u

typedef struct {
    i32  wd;
    u32  mask;
    u32  cookie;
    u32  len;
    char name[INOTIFY_NAME_MAX];
} in_event_t;

typedef struct {
    bool    used;
    bool    nonblock;
    int     id;
    file_t *file;
    in_event_t q[INOTIFY_Q_SLOTS];
    u32     q_head, q_tail, q_count;
    bool    overflow_queued;
    i32     next_wd;
} in_inst_t;

typedef struct {
    bool    used;
    i32     wd;
    int     inst_id;
    char    path[256];
    u32     mask;
    bool    is_dir;
    bool    oneshot;
} in_watch_t;

static in_inst_t  g_in_insts[INOTIFY_MAX_INSTANCES];
static in_watch_t g_in_watches[INOTIFY_MAX_WATCHES];
static spinlock_t g_in_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_FILES, "inotify");

static file_operations_t g_inotify_fops;

static in_inst_t *in_inst_from_file(file_t *f) {
    if (!f || f->fops != &g_inotify_fops || !f->private_data) return NULL;
    return (in_inst_t *)f->private_data;
}

static bool in_queue_locked(in_inst_t *inst, i32 wd, u32 mask, u32 cookie,
                            const char *name) {
    if (!inst || !inst->used) return false;
    if (inst->q_count >= INOTIFY_Q_SLOTS - 1) {
        if (!inst->overflow_queued) {
            in_event_t *ev = &inst->q[inst->q_tail];
            memset(ev, 0, sizeof(*ev));
            ev->wd = -1;
            ev->mask = YAM_IN_Q_OVERFLOW;
            ev->cookie = 0;
            ev->len = 0;
            ev->name[0] = 0;
            inst->q_tail = (inst->q_tail + 1u) % INOTIFY_Q_SLOTS;
            inst->q_count++;
            inst->overflow_queued = true;
        }
        return false;
    }
    in_event_t *ev = &inst->q[inst->q_tail];
    memset(ev, 0, sizeof(*ev));
    ev->wd = wd;
    ev->mask = mask;
    ev->cookie = cookie;
    if (name && name[0]) {
        usize n = strlen(name);
        if (n >= INOTIFY_NAME_MAX) n = INOTIFY_NAME_MAX - 1;
        memcpy(ev->name, name, n);
        ev->name[n] = 0;
        ev->len = (u32)((n + 1u + 3u) & ~3u);
    } else {
        ev->len = 0;
    }
    inst->q_tail = (inst->q_tail + 1u) % INOTIFY_Q_SLOTS;
    inst->q_count++;
    return true;
}

static bool in_mask_match(u32 watch_mask, u32 event_mask) {
    if (event_mask & (YAM_IN_IGNORED | YAM_IN_Q_OVERFLOW)) return true;
    return (watch_mask & event_mask) != 0;
}

void inotify_notify_self(const char *abs_path, u32 mask, u32 cookie) {
    if (!abs_path || !mask) return;
    file_t *wake[INOTIFY_MAX_INSTANCES];
    int nwake = 0;
    u64 fl = spin_lock_irqsave(&g_in_lock);
    for (int i = 0; i < INOTIFY_MAX_WATCHES; i++) {
        in_watch_t *w = &g_in_watches[i];
        if (!w->used || strcmp(w->path, abs_path) != 0) continue;
        if (!in_mask_match(w->mask, mask)) continue;
        if (w->inst_id < 0 || w->inst_id >= INOTIFY_MAX_INSTANCES) continue;
        in_inst_t *inst = &g_in_insts[w->inst_id];
        if (!inst->used) continue;
        if (in_queue_locked(inst, w->wd, mask, cookie, NULL)) {
            if (inst->file) {
                bool seen = false;
                for (int k = 0; k < nwake; k++) if (wake[k] == inst->file) seen = true;
                if (!seen && nwake < INOTIFY_MAX_INSTANCES) wake[nwake++] = inst->file;
            }
        }
        if (w->oneshot) {
            w->used = false;
        }
    }
    spin_unlock_irqrestore(&g_in_lock, fl);
    for (int i = 0; i < nwake; i++) epoll_notify_file(wake[i], POLLIN);
}

void inotify_notify_child(const char *dir_path, const char *name, u32 mask, u32 cookie) {
    if (!dir_path || !mask) return;
    file_t *wake[INOTIFY_MAX_INSTANCES];
    int nwake = 0;
    u64 fl = spin_lock_irqsave(&g_in_lock);
    for (int i = 0; i < INOTIFY_MAX_WATCHES; i++) {
        in_watch_t *w = &g_in_watches[i];
        if (!w->used || !w->is_dir) continue;
        if (strcmp(w->path, dir_path) != 0) continue;
        if (!in_mask_match(w->mask, mask)) continue;
        if (w->inst_id < 0 || w->inst_id >= INOTIFY_MAX_INSTANCES) continue;
        in_inst_t *inst = &g_in_insts[w->inst_id];
        if (!inst->used) continue;
        if (in_queue_locked(inst, w->wd, mask, cookie, name)) {
            if (inst->file) {
                bool seen = false;
                for (int k = 0; k < nwake; k++) if (wake[k] == inst->file) seen = true;
                if (!seen && nwake < INOTIFY_MAX_INSTANCES) wake[nwake++] = inst->file;
            }
        }
        if (w->oneshot) w->used = false;
    }
    spin_unlock_irqrestore(&g_in_lock, fl);
    for (int i = 0; i < nwake; i++) epoll_notify_file(wake[i], POLLIN);
}

static int inotify_poll(file_t *file) {
    in_inst_t *inst = in_inst_from_file(file);
    if (!inst) return 0;
    u64 fl = spin_lock_irqsave(&g_in_lock);
    int ev = (inst->used && inst->q_count > 0) ? POLLIN : 0;
    spin_unlock_irqrestore(&g_in_lock, fl);
    return ev;
}

static isize inotify_read(file_t *file, void *buf, usize count) {
    in_inst_t *inst = in_inst_from_file(file);
    if (!inst || !buf) return -EINVAL;
    if (count == 0) return 0;
    u8 *out = (u8 *)buf;
    bool nonblock = (file->flags & VFS_O_NONBLOCK) != 0;
    for (;;) {
        u64 fl = spin_lock_irqsave(&g_in_lock);
        if (!inst->used) { spin_unlock_irqrestore(&g_in_lock, fl); return -EBADF; }
        if (inst->q_count == 0) {
            bool nb = nonblock || inst->nonblock;
            spin_unlock_irqrestore(&g_in_lock, fl);
            if (nb) return -EAGAIN;
            task_sleep_ms(1);
            continue;
        }
        usize done = 0;
        while (inst->q_count > 0) {
            in_event_t *ev = &inst->q[inst->q_head];
            usize rec = sizeof(yam_inotify_event_t) + ev->len;
            if (done + rec > count) {
                if (done == 0) {
                    spin_unlock_irqrestore(&g_in_lock, fl);
                    return -EINVAL;
                }
                break;
            }
            yam_inotify_event_t hdr;
            hdr.wd = ev->wd;
            hdr.mask = ev->mask;
            hdr.cookie = ev->cookie;
            hdr.len = ev->len;
            memcpy(out + done, &hdr, sizeof(hdr));
            done += sizeof(hdr);
            if (ev->len > 0) {
                usize nlen = ev->len;
                if (nlen > INOTIFY_NAME_MAX) nlen = INOTIFY_NAME_MAX;
                usize slen = strlen(ev->name) + 1;
                if (slen > nlen) slen = nlen;
                memcpy(out + done, ev->name, slen);
                if (nlen > slen) memset(out + done + slen, 0, nlen - slen);
                done += nlen;
            }
            if (ev->mask == YAM_IN_Q_OVERFLOW) inst->overflow_queued = false;
            inst->q_head = (inst->q_head + 1u) % INOTIFY_Q_SLOTS;
            inst->q_count--;
        }
        if (inst->q_count == 0) inst->overflow_queued = false;
        spin_unlock_irqrestore(&g_in_lock, fl);
        if (done > 0) return (isize)done;
    }
}

static isize inotify_write(file_t *file, const void *buf, usize count) {
    (void)file; (void)buf; (void)count;
    return -EINVAL;
}

static int inotify_close(file_t *file) {
    in_inst_t *inst = in_inst_from_file(file);
    if (!inst) return 0;
    u64 fl = spin_lock_irqsave(&g_in_lock);
    for (int i = 0; i < INOTIFY_MAX_WATCHES; i++) {
        if (g_in_watches[i].used && g_in_watches[i].inst_id == inst->id) {
            g_in_watches[i].used = false;
        }
    }
    inst->file = NULL;
    inst->used = false;
    inst->q_count = 0;
    inst->q_head = inst->q_tail = 0;
    inst->overflow_queued = false;
    spin_unlock_irqrestore(&g_in_lock, fl);
    file->private_data = NULL;
    return 0;
}

static file_operations_t g_inotify_fops = {
    .read = inotify_read,
    .write = inotify_write,
    .mmap = NULL,
    .poll = inotify_poll,
    .close = inotify_close,
};

int inotify_init1_kernel(u32 flags) {
    u64 fl = spin_lock_irqsave(&g_in_lock);
    int idx = -1;
    for (int i = 0; i < INOTIFY_MAX_INSTANCES; i++) {
        if (!g_in_insts[i].used) { idx = i; break; }
    }
    if (idx < 0) {
        spin_unlock_irqrestore(&g_in_lock, fl);
        return -EMFILE;
    }
    in_inst_t *inst = &g_in_insts[idx];
    memset(inst, 0, sizeof(*inst));
    inst->used = true;
    inst->id = idx;
    inst->nonblock = (flags & VFS_O_NONBLOCK) != 0;
    inst->next_wd = 1;
    spin_unlock_irqrestore(&g_in_lock, fl);

    file_t *f = vfs_file_alloc();
    if (!f) {
        fl = spin_lock_irqsave(&g_in_lock);
        inst->used = false;
        spin_unlock_irqrestore(&g_in_lock, fl);
        return -ENOMEM;
    }
    f->fops = &g_inotify_fops;
    f->private_data = inst;
    f->ref_count = 1;
    f->mount_idx = -1;
    f->flags = (flags & VFS_O_NONBLOCK) ? VFS_O_NONBLOCK : 0;
    strncpy(f->path, "anon_inode:inotify", sizeof(f->path) - 1);
    inst->file = f;
    int fd = fd_alloc(f);
    if (fd < 0) {
        inst->file = NULL;
        vfs_file_release(f);
        return -EMFILE;
    }
    if (flags & VFS_O_CLOEXEC) fd_set_flags(fd, 1u);
    return fd;
}

int inotify_add_watch_kernel(int fd, const char *path, u32 mask) {
    if (!path || !path[0]) return -EINVAL;
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    in_inst_t *inst = in_inst_from_file(f);
    if (!inst) {
        vfs_file_release(f);
        return -EINVAL;
    }
    char abs[256];
    int crc = vfs_canonicalize_path_public(path, (mask & YAM_IN_DONT_FOLLOW) == 0,
                                           abs, sizeof(abs));
    if (crc < 0) {
        vfs_file_release(f);
        return crc;
    }
    yam_stat_t st;
    if (sys_stat(abs, &st) < 0) {
        vfs_file_release(f);
        return -ENOENT;
    }
    bool is_dir = (st.mode & YAM_S_IFDIR) != 0;
    if ((mask & YAM_IN_ONLYDIR) && !is_dir) {
        vfs_file_release(f);
        return -ENOTDIR;
    }
    u32 eff_mask = mask & ~(YAM_IN_ONLYDIR | YAM_IN_DONT_FOLLOW | YAM_IN_EXCL_UNLINK |
                            YAM_IN_MASK_ADD | YAM_IN_ONESHOT);
    bool oneshot = (mask & YAM_IN_ONESHOT) != 0;

    u64 fl = spin_lock_irqsave(&g_in_lock);
    /* Existing watch on the same object for this instance? */
    for (int i = 0; i < INOTIFY_MAX_WATCHES; i++) {
        in_watch_t *w = &g_in_watches[i];
        if (w->used && w->inst_id == inst->id && strcmp(w->path, abs) == 0) {
            if (mask & YAM_IN_MASK_ADD) w->mask |= eff_mask;
            else w->mask = eff_mask;
            w->oneshot = oneshot;
            i32 wd = w->wd;
            spin_unlock_irqrestore(&g_in_lock, fl);
            vfs_file_release(f);
            return wd;
        }
    }
    int slot = -1;
    for (int i = 0; i < INOTIFY_MAX_WATCHES; i++) {
        if (!g_in_watches[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&g_in_lock, fl);
        vfs_file_release(f);
        return -ENOSPC;
    }
    in_watch_t *w = &g_in_watches[slot];
    memset(w, 0, sizeof(*w));
    w->used = true;
    w->wd = inst->next_wd++;
    if (inst->next_wd <= 0) inst->next_wd = 1;
    w->inst_id = inst->id;
    strncpy(w->path, abs, sizeof(w->path) - 1);
    w->mask = eff_mask;
    w->is_dir = is_dir;
    w->oneshot = oneshot;
    i32 wd = w->wd;
    spin_unlock_irqrestore(&g_in_lock, fl);
    vfs_file_release(f);
    return wd;
}

int inotify_rm_watch_kernel(int fd, i32 wd) {
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    in_inst_t *inst = in_inst_from_file(f);
    if (!inst) {
        vfs_file_release(f);
        return -EINVAL;
    }
    int rc = -EINVAL;
    u64 fl = spin_lock_irqsave(&g_in_lock);
    for (int i = 0; i < INOTIFY_MAX_WATCHES; i++) {
        in_watch_t *w = &g_in_watches[i];
        if (w->used && w->inst_id == inst->id && w->wd == wd) {
            w->used = false;
            (void)in_queue_locked(inst, wd, YAM_IN_IGNORED, 0, NULL);
            rc = 0;
            break;
        }
    }
    bool wake = (rc == 0 && inst->file != NULL);
    file_t *wakef = inst->file;
    spin_unlock_irqrestore(&g_in_lock, fl);
    vfs_file_release(f);
    if (wake && wakef) epoll_notify_file(wakef, POLLIN);
    return rc;
}
