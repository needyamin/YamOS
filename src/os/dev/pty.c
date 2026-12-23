/* ============================================================================
 * YamKernel — Pseudo-terminal subsystem (Phase 6 t1)
 * ============================================================================ */
#include "pty.h"
#include "../../fs/vfs.h"
#include "../../fs/poll.h"
#include "../../sched/sched.h"
#include "../../sched/wait.h"
#include "../../lib/spinlock.h"
#include "../../lib/string.h"
#include "../../mem/heap.h"
#include "../../nexus/graph.h"
#include <nexus/errno.h>

#define PTY_MAX        YAM_PTY_MAX
#define PTY_BUF_SIZE   4096u
#define PTY_LINE_MAX   1024u
#define VFS_O_NONBLOCK 0x0800u
#define VFS_O_CLOEXEC  0x8000u

typedef struct pty {
    bool used;
    bool granted;
    bool unlocked;
    bool master_open;
    bool slave_open;
    u32  id;
    yam_termios_t termios;
    yam_winsize_t winsize;
    u64  fg_pgid;
    /* master reads bytes written by slave (output) */
    u8   out_buf[PTY_BUF_SIZE];
    u32  out_head, out_tail, out_count;
    /* slave reads bytes committed from master (input) */
    u8   in_buf[PTY_BUF_SIZE];
    u32  in_head, in_tail, in_count;
    /* canonical line assembly */
    u8   line_buf[PTY_LINE_MAX];
    u32  line_len;
    file_t *master_file;
    file_t *slave_file;
} pty_t;

static pty_t g_ptys[PTY_MAX];
static spinlock_t g_pty_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_FILES, "pty");

static void pty_defaults(yam_termios_t *t) {
    memset(t, 0, sizeof(*t));
    t->c_iflag = YAM_ICRNL | YAM_IXON;
    t->c_oflag = YAM_OPOST | YAM_ONLCR;
    t->c_cflag = YAM_B38400 | YAM_CS8 | YAM_CREAD | YAM_CLOCAL;
    t->c_lflag = YAM_ISIG | YAM_ICANON | YAM_ECHO | YAM_ECHOE | YAM_ECHOK |
                 YAM_ECHOCTL | YAM_IEXTEN;
    t->c_cc[YAM_VINTR] = 3;
    t->c_cc[YAM_VQUIT] = 28;
    t->c_cc[YAM_VERASE] = 127;
    t->c_cc[YAM_VKILL] = 21;
    t->c_cc[YAM_VEOF] = 4;
    t->c_cc[YAM_VTIME] = 0;
    t->c_cc[YAM_VMIN] = 1;
    t->c_cc[YAM_VSTOP] = 19;
    t->c_cc[YAM_VSTART] = 17;
    t->c_cc[YAM_VSUSP] = 26;
    t->c_cc[YAM_VWERASE] = 23;
    t->c_cc[YAM_VREPRINT] = 18;
    t->c_cc[YAM_VLNEXT] = 22;
    t->c_ispeed = 38400;
    t->c_ospeed = 38400;
}

static bool pty_signal_pending(void) {
    task_t *cur = sched_current();
    if (!cur) return false;
    u32 pend = cur->signal_pending & ~cur->sig_mask;
    if (!pend) return false;
    u32 wake = (1u << SIGINT) | (1u << SIGQUIT) | (1u << SIGKILL) |
               (1u << SIGTERM) | (1u << SIGSTOP) | (1u << SIGTSTP);
    return (pend & wake) != 0;
}

static inline bool pty_ring_push(u8 *buf, u32 *head, u32 *tail, u32 *count,
                                 u8 c, u32 cap) {
    (void)head;
    if (*count >= cap) return false;
    buf[*tail] = c;
    *tail = (*tail + 1u) % cap;
    (*count)++;
    return true;
}

static inline bool pty_ring_pop(u8 *buf, u32 *head, u32 *tail, u32 *count,
                                u8 *out, u32 cap) {
    (void)tail;
    if (*count == 0) return false;
    *out = buf[*head];
    *head = (*head + 1u) % cap;
    (*count)--;
    return true;
}

static pty_t *pty_from_file(file_t *f, bool *is_master) {
    if (!f) return NULL;
    if (f->fops == NULL) return NULL;
    /* fops pointers are declared below; compare via helper prototypes */
    extern file_operations_t g_pty_master_fops;
    extern file_operations_t g_pty_slave_fops;
    if (f->fops == &g_pty_master_fops) {
        if (is_master) *is_master = true;
        return (pty_t *)f->private_data;
    }
    if (f->fops == &g_pty_slave_fops) {
        if (is_master) *is_master = false;
        return (pty_t *)f->private_data;
    }
    return NULL;
}

static pty_t *pty_by_id_locked(u32 id) {
    if (id >= PTY_MAX) return NULL;
    pty_t *p = &g_ptys[id];
    if (!p->used) return NULL;
    return p;
}

static void pty_master_notify(pty_t *p) {
    file_t *f = p->master_file;
    if (f) epoll_notify_file(f, POLLIN);
}

static void pty_slave_notify(pty_t *p) {
    file_t *f = p->slave_file;
    if (f) epoll_notify_file(f, POLLIN);
}

static int pty_master_poll(file_t *file) {
    pty_t *p = pty_from_file(file, NULL);
    if (!p) return 0;
    int ev = 0;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    if (p->out_count > 0) ev |= POLLIN;
    if (p->slave_open || p->out_count < PTY_BUF_SIZE) ev |= POLLOUT;
    if (!p->slave_open) ev |= POLLHUP;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return ev;
}

static int pty_slave_poll(file_t *file) {
    pty_t *p = pty_from_file(file, NULL);
    if (!p) return 0;
    int ev = 0;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    if (p->in_count > 0) ev |= POLLIN;
    if (p->master_open) ev |= POLLOUT;
    if (!p->master_open) ev |= POLLHUP;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return ev;
}

static void pty_echo_locked(pty_t *p, u8 c) {
    if (!(p->termios.c_lflag & YAM_ECHO)) return;
    pty_ring_push(p->out_buf, &p->out_head, &p->out_tail, &p->out_count, c, PTY_BUF_SIZE);
}

static void pty_echo_ctl_locked(pty_t *p, u8 c) {
    if (!(p->termios.c_lflag & YAM_ECHO)) return;
    if (p->termios.c_lflag & YAM_ECHOCTL) {
        pty_echo_locked(p, '^');
        pty_echo_locked(p, (u8)(c + 64));
    } else {
        pty_echo_locked(p, c);
    }
}

static void pty_commit_line_locked(pty_t *p) {
    for (u32 i = 0; i < p->line_len; i++) {
        pty_ring_push(p->in_buf, &p->in_head, &p->in_tail, &p->in_count,
                      p->line_buf[i], PTY_BUF_SIZE);
    }
    p->line_len = 0;
}

static isize pty_master_read(file_t *file, void *buf, usize count) {
    pty_t *p = pty_from_file(file, NULL);
    if (!p || !buf) return -EINVAL;
    if (count == 0) return 0;
    u8 *out = (u8 *)buf;
    bool nonblock = (file->flags & VFS_O_NONBLOCK) != 0;
    for (;;) {
        u64 fl = spin_lock_irqsave(&g_pty_lock);
        if (!p->used) { spin_unlock_irqrestore(&g_pty_lock, fl); return -EIO; }
        usize n = 0;
        while (n < count) {
            u8 c;
            if (!pty_ring_pop(p->out_buf, &p->out_head, &p->out_tail, &p->out_count,
                              &c, PTY_BUF_SIZE)) break;
            out[n++] = c;
        }
        bool slave_open = p->slave_open;
        spin_unlock_irqrestore(&g_pty_lock, fl);
        if (n > 0) return (isize)n;
        if (!slave_open) return 0;
        if (nonblock) return -EAGAIN;
        if (pty_signal_pending()) return -EINTR;
        task_sleep_ms(1);
    }
}

static isize pty_slave_read(file_t *file, void *buf, usize count) {
    pty_t *p = pty_from_file(file, NULL);
    if (!p || !buf) return -EINVAL;
    if (count == 0) return 0;
    u8 *out = (u8 *)buf;
    bool nonblock = (file->flags & VFS_O_NONBLOCK) != 0;
    for (;;) {
        u64 fl = spin_lock_irqsave(&g_pty_lock);
        if (!p->used) { spin_unlock_irqrestore(&g_pty_lock, fl); return -EIO; }
        usize n = 0;
        while (n < count) {
            u8 c;
            if (!pty_ring_pop(p->in_buf, &p->in_head, &p->in_tail, &p->in_count,
                              &c, PTY_BUF_SIZE)) break;
            out[n++] = c;
        }
        bool master_open = p->master_open;
        spin_unlock_irqrestore(&g_pty_lock, fl);
        if (n > 0) return (isize)n;
        if (!master_open) return 0;
        if (nonblock) return -EAGAIN;
        if (pty_signal_pending()) return -EINTR;
        task_sleep_ms(1);
    }
}

static isize pty_master_write(file_t *file, const void *buf, usize count) {
    pty_t *p = pty_from_file(file, NULL);
    if (!p || !buf) return -EINVAL;
    if (count == 0) return 0;
    const u8 *src = (const u8 *)buf;
    usize done = 0;
    for (usize i = 0; i < count; i++) {
        u8 c = src[i];
        int sig = 0;
        bool notify_master = false, notify_slave = false;
        u64 fl = spin_lock_irqsave(&g_pty_lock);
        if (!p->used || !p->slave_open) {
            spin_unlock_irqrestore(&g_pty_lock, fl);
            return done > 0 ? (isize)done : -EIO;
        }
        if ((p->termios.c_iflag & YAM_ICRNL) && c == '\r') c = '\n';
        if ((p->termios.c_lflag & YAM_ISIG) &&
            (c == p->termios.c_cc[YAM_VINTR] || c == p->termios.c_cc[YAM_VQUIT] ||
             c == p->termios.c_cc[YAM_VSUSP])) {
            if (c == p->termios.c_cc[YAM_VINTR]) sig = SIGINT;
            else if (c == p->termios.c_cc[YAM_VQUIT]) sig = SIGQUIT;
            else sig = SIGTSTP;
            if (p->termios.c_lflag & YAM_ECHO) {
                pty_echo_ctl_locked(p, c);
                pty_echo_locked(p, '\n');
                notify_master = true;
            }
            if (p->termios.c_lflag & YAM_NOFLSH) {
                p->line_len = 0;
                p->in_head = p->in_tail = p->in_count = 0;
            } else {
                p->line_len = 0;
            }
            spin_unlock_irqrestore(&g_pty_lock, fl);
            if (sig && p->fg_pgid) {
                sched_send_signal_pgrp(p->fg_pgid, (u32)sig);
            }
            if (notify_master) pty_master_notify(p);
            done++;
            continue;
        }
        if (p->termios.c_lflag & YAM_ICANON) {
            u8 erase = p->termios.c_cc[YAM_VERASE];
            u8 killc = p->termios.c_cc[YAM_VKILL];
            u8 eofc = p->termios.c_cc[YAM_VEOF];
            if (c == erase || c == 8) {
                if (p->line_len > 0) {
                    p->line_len--;
                    if (p->termios.c_lflag & YAM_ECHOE) {
                        pty_echo_locked(p, '\b');
                        pty_echo_locked(p, ' ');
                        pty_echo_locked(p, '\b');
                        notify_master = true;
                    }
                }
            } else if (c == killc) {
                while (p->line_len > 0) {
                    p->line_len--;
                    if (p->termios.c_lflag & YAM_ECHOE) {
                        pty_echo_locked(p, '\b');
                        pty_echo_locked(p, ' ');
                        pty_echo_locked(p, '\b');
                    }
                }
                notify_master = true;
            } else if (c == eofc) {
                if (p->line_len > 0) {
                    pty_commit_line_locked(p);
                    notify_slave = true;
                }
            } else {
                if (p->line_len + 1 < PTY_LINE_MAX) {
                    p->line_buf[p->line_len++] = c;
                }
                if (c == '\n') {
                    pty_echo_locked(p, '\n');
                    notify_master = true;
                    pty_commit_line_locked(p);
                    notify_slave = true;
                } else {
                    pty_echo_locked(p, c);
                    if (p->termios.c_lflag & YAM_ECHO) notify_master = true;
                }
            }
        } else {
            pty_ring_push(p->in_buf, &p->in_head, &p->in_tail, &p->in_count, c, PTY_BUF_SIZE);
            notify_slave = true;
            if (p->termios.c_lflag & YAM_ECHO) {
                pty_echo_locked(p, c);
                notify_master = true;
            }
        }
        spin_unlock_irqrestore(&g_pty_lock, fl);
        if (notify_master) pty_master_notify(p);
        if (notify_slave) pty_slave_notify(p);
        done++;
    }
    return (isize)done;
}

static isize pty_slave_write(file_t *file, const void *buf, usize count) {
    pty_t *p = pty_from_file(file, NULL);
    if (!p || !buf) return -EINVAL;
    if (count == 0) return 0;
    const u8 *src = (const u8 *)buf;
    usize done = 0;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    if (!p->used || !p->master_open) {
        spin_unlock_irqrestore(&g_pty_lock, fl);
        return -EIO;
    }
    for (usize i = 0; i < count; i++) {
        u8 c = src[i];
        if ((p->termios.c_oflag & YAM_OPOST) && (p->termios.c_oflag & YAM_ONLCR) && c == '\n') {
            if (!pty_ring_push(p->out_buf, &p->out_head, &p->out_tail, &p->out_count,
                               '\r', PTY_BUF_SIZE)) break;
        }
        if (!pty_ring_push(p->out_buf, &p->out_head, &p->out_tail, &p->out_count,
                           c, PTY_BUF_SIZE)) break;
        done++;
    }
    spin_unlock_irqrestore(&g_pty_lock, fl);
    if (done > 0) pty_master_notify(p);
    return (isize)done;
}

static int pty_master_close(file_t *file) {
    bool is_master = false;
    pty_t *p = pty_from_file(file, &is_master);
    if (!p) return 0;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    if (is_master) {
        p->master_open = false;
        p->master_file = NULL;
    } else {
        p->slave_open = false;
        p->slave_file = NULL;
    }
    file_t *peer = is_master ? p->slave_file : p->master_file;
    bool both_closed = !p->master_open && !p->slave_open;
    if (both_closed) {
        memset(p, 0, sizeof(*p));
    }
    spin_unlock_irqrestore(&g_pty_lock, fl);
    if (peer) epoll_notify_file(peer, POLLHUP | POLLIN);
    file->private_data = NULL;
    return 0;
}

file_operations_t g_pty_master_fops = {
    .read = pty_master_read,
    .write = pty_master_write,
    .mmap = NULL,
    .poll = pty_master_poll,
    .close = pty_master_close,
};

file_operations_t g_pty_slave_fops = {
    .read = pty_slave_read,
    .write = pty_slave_write,
    .mmap = NULL,
    .poll = pty_slave_poll,
    .close = pty_master_close,
};

static int pty_install_file(pty_t *p, bool master, u32 flags) {
    file_t *f = vfs_file_alloc();
    if (!f) return -ENOMEM;
    f->fops = master ? &g_pty_master_fops : &g_pty_slave_fops;
    f->private_data = p;
    f->ref_count = 1;
    f->flags = flags;
    f->mount_idx = -1;
    f->fd_cap_slot = (u16)YAM_CAP_VFS;
    f->fd_cap_perms = YAM_PERM_ALL;
    if (master) {
        strncpy(f->path, "/dev/ptmx", sizeof(f->path) - 1);
    } else {
        char tmp[32];
        tmp[0] = 0;
        /* manual small snprintf-free path build */
        const char *pfx = "/dev/pts/";
        int k = 0;
        while (pfx[k]) { tmp[k] = pfx[k]; k++; }
        char digits[8];
        int nd = 0;
        u32 v = p->id;
        if (v == 0) digits[nd++] = '0';
        while (v > 0 && nd < 8) { digits[nd++] = (char)('0' + (v % 10u)); v /= 10u; }
        while (nd > 0 && k < (int)sizeof(tmp) - 1) tmp[k++] = digits[--nd];
        tmp[k] = 0;
        strncpy(f->path, tmp, sizeof(f->path) - 1);
    }
    int fd = fd_alloc(f);
    if (fd < 0) {
        vfs_file_release(f);
        return -EMFILE;
    }
    if (flags & VFS_O_CLOEXEC) fd_set_flags(fd, 1u);
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    if (master) {
        p->master_open = true;
        p->master_file = f;
    } else {
        p->slave_open = true;
        p->slave_file = f;
    }
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return fd;
}

int pty_open_master_fd(u32 flags) {
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    int idx = -1;
    for (u32 i = 0; i < PTY_MAX; i++) {
        if (!g_ptys[i].used) { idx = i; break; }
    }
    if (idx < 0) {
        spin_unlock_irqrestore(&g_pty_lock, fl);
        return -EMFILE;
    }
    pty_t *p = &g_ptys[idx];
    memset(p, 0, sizeof(*p));
    p->used = true;
    p->id = (u32)idx;
    pty_defaults(&p->termios);
    p->winsize.ws_row = 25;
    p->winsize.ws_col = 80;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    int fd = pty_install_file(p, true, flags);
    if (fd < 0) {
        fl = spin_lock_irqsave(&g_pty_lock);
        memset(p, 0, sizeof(*p));
        spin_unlock_irqrestore(&g_pty_lock, fl);
    }
    return fd;
}

int pty_open_slave_fd(u32 id, u32 flags) {
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    pty_t *p = pty_by_id_locked(id);
    if (!p || !p->master_open || !p->unlocked || p->slave_open) {
        spin_unlock_irqrestore(&g_pty_lock, fl);
        return p ? -EBUSY : -ENOENT;
    }
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return pty_install_file(p, false, flags);
}

int pty_grant_fd(int fd) {
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    bool is_master = false;
    pty_t *p = pty_from_file(f, &is_master);
    int rc = -ENOTTY;
    if (p && is_master) {
        u64 fl = spin_lock_irqsave(&g_pty_lock);
        p->granted = true;
        spin_unlock_irqrestore(&g_pty_lock, fl);
        rc = 0;
    }
    vfs_file_release(f);
    return rc;
}

int pty_unlock_fd(int fd) {
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    bool is_master = false;
    pty_t *p = pty_from_file(f, &is_master);
    int rc = -ENOTTY;
    if (p && is_master) {
        u64 fl = spin_lock_irqsave(&g_pty_lock);
        p->unlocked = true;
        spin_unlock_irqrestore(&g_pty_lock, fl);
        rc = 0;
    }
    vfs_file_release(f);
    return rc;
}

int pty_ptsname_fd(int fd, char *out, usize cap) {
    file_t *f = fd_get_ref(fd);
    if (!f) return -EBADF;
    bool is_master = false;
    pty_t *p = pty_from_file(f, &is_master);
    int rc = -ENOTTY;
    if (p && is_master && out && cap > 8) {
        char tmp[32];
        int k = 0;
        const char *pfx = "/dev/pts/";
        while (pfx[k]) { tmp[k] = pfx[k]; k++; }
        char digits[8];
        int nd = 0;
        u32 v = p->id;
        if (v == 0) digits[nd++] = '0';
        while (v > 0 && nd < 8) { digits[nd++] = (char)('0' + (v % 10u)); v /= 10u; }
        while (nd > 0 && k < (int)sizeof(tmp) - 1) tmp[k++] = digits[--nd];
        tmp[k] = 0;
        if ((usize)k + 1 <= cap) {
            memcpy(out, tmp, (usize)k + 1);
            rc = 0;
        } else {
            rc = -ERANGE;
        }
    }
    vfs_file_release(f);
    return rc;
}

bool pty_path_exists(const char *rel_path) {
    if (!rel_path) return false;
    if (strcmp(rel_path, "ptmx") == 0) return true;
    if (strncmp(rel_path, "pts/", 4) != 0) return false;
    const char *n = rel_path + 4;
    if (!n[0] || !n[1]) return false;
    u32 id = 0;
    for (const char *q = n; *q; q++) {
        if (*q < '0' || *q > '9') return false;
        id = id * 10u + (u32)(*q - '0');
        if (id >= PTY_MAX) return false;
    }
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    bool ok = g_ptys[id].used;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return ok;
}

int pty_is_master_file(struct file *f) {
    bool m = false;
    return pty_from_file(f, &m) && m ? 1 : 0;
}

int pty_is_slave_file(struct file *f) {
    bool m = true;
    return pty_from_file(f, &m) && !m ? 1 : 0;
}

int pty_get_termios(struct file *f, yam_termios_t *out) {
    pty_t *p = pty_from_file(f, NULL);
    if (!p || !out) return -ENOTTY;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    *out = p->termios;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return 0;
}

int pty_set_termios(struct file *f, const yam_termios_t *in, int flush) {
    pty_t *p = pty_from_file(f, NULL);
    if (!p || !in) return -ENOTTY;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    p->termios = *in;
    if (flush) {
        p->in_head = p->in_tail = p->in_count = 0;
        p->out_head = p->out_tail = p->out_count = 0;
        p->line_len = 0;
    }
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return 0;
}

int pty_get_winsize(struct file *f, yam_winsize_t *out) {
    pty_t *p = pty_from_file(f, NULL);
    if (!p || !out) return -ENOTTY;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    *out = p->winsize;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return 0;
}

int pty_set_winsize(struct file *f, const yam_winsize_t *in) {
    pty_t *p = pty_from_file(f, NULL);
    if (!p || !in) return -ENOTTY;
    bool changed = false;
    u64 pgid = 0;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    if (p->winsize.ws_row != in->ws_row || p->winsize.ws_col != in->ws_col ||
        p->winsize.ws_xpixel != in->ws_xpixel || p->winsize.ws_ypixel != in->ws_ypixel) {
        changed = true;
    }
    p->winsize = *in;
    pgid = p->fg_pgid;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    if (changed && pgid) sched_send_signal_pgrp(pgid, SIGWINCH);
    return 0;
}

int pty_get_fg_pgrp(struct file *f, i32 *out) {
    pty_t *p = pty_from_file(f, NULL);
    if (!p || !out) return -ENOTTY;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    *out = (i32)p->fg_pgid;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return 0;
}

int pty_set_fg_pgrp(struct file *f, i32 pgid) {
    pty_t *p = pty_from_file(f, NULL);
    if (!p) return -ENOTTY;
    if (pgid < 0) return -EINVAL;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    p->fg_pgid = (u64)pgid;
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return 0;
}

int pty_readable_bytes(struct file *f, i32 *out) {
    bool master = false;
    pty_t *p = pty_from_file(f, &master);
    if (!p || !out) return -ENOTTY;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    *out = (i32)(master ? p->out_count : p->in_count);
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return 0;
}

int pty_flush(struct file *f, int queue) {
    pty_t *p = pty_from_file(f, NULL);
    if (!p) return -ENOTTY;
    u64 fl = spin_lock_irqsave(&g_pty_lock);
    if (queue == 0 || queue == 2) {
        p->in_head = p->in_tail = p->in_count = 0;
        p->line_len = 0;
    }
    if (queue == 1 || queue == 2) {
        p->out_head = p->out_tail = p->out_count = 0;
    }
    spin_unlock_irqrestore(&g_pty_lock, fl);
    return 0;
}
