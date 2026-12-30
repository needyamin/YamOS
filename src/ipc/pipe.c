/* ============================================================================
 * YamKernel — Anonymous Pipe Implementation
 * Ring-buffer based unidirectional byte stream.
 * Integrates with VFS file_operations for read/write via FDs.
 * ============================================================================ */
#include "pipe.h"
#include "../fs/vfs.h"
#include "../fs/poll.h"
#include "../mem/heap.h"
#include "../mem/pmm.h"
#include "../mem/slab.h"
#include "../mem/vmm.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../sched/sched.h"
#include "../include/nexus/errno.h"

static kmem_cache_t *g_pipe_cache = NULL;
static u64 g_pipe_allocs = 0;
static u64 g_pipe_frees = 0;

void pipe_get_object_stats(u64 *allocs, u64 *frees) {
    if (allocs) *allocs = __atomic_load_n(&g_pipe_allocs, __ATOMIC_RELAXED);
    if (frees)  *frees  = __atomic_load_n(&g_pipe_frees, __ATOMIC_RELAXED);
}

static pipe_t *pipe_alloc_obj(void) {
    if (!g_pipe_cache) {
        g_pipe_cache = kmem_cache_create("pipe_t", sizeof(pipe_t), 16);
    }
    pipe_t *p = g_pipe_cache ? (pipe_t *)kmem_cache_alloc(g_pipe_cache)
                             : (pipe_t *)kmalloc(sizeof(pipe_t));
    if (p) __atomic_fetch_add(&g_pipe_allocs, 1, __ATOMIC_RELAXED);
    return p;
}

static void pipe_free_obj(pipe_t *p) {
    if (!p) return;
    if (p->buf) {
        pmm_free_page(vmm_virt_hhdm_to_phys(p->buf));
        p->buf = NULL;
    }
    if (g_pipe_cache) kmem_cache_free(g_pipe_cache, p);
    else kfree(p);
    __atomic_fetch_add(&g_pipe_frees, 1, __ATOMIC_RELAXED);
}

/* ---- Pipe File Operations ---- */

static isize pipe_read(file_t *file, void *buf, usize count) {
    pipe_t *p = (pipe_t *)file->private_data;
    if (!p) return -1;

    u64 flags = spin_lock_irqsave(&p->lock);

    /* Block until data is available or all writers have closed */
    while (p->count == 0) {
        if (p->writers_open == 0) {
            spin_unlock_irqrestore(&p->lock, flags);
            return 0;  /* EOF */
        }
        spin_unlock_irqrestore(&p->lock, flags);
        sched_yield();
        flags = spin_lock_irqsave(&p->lock);
    }

    /* Read as much as available */
    usize to_read = count < p->count ? count : p->count;
    u8 *dst = (u8 *)buf;
    if (p->buf) {
        for (usize i = 0; i < to_read; i++) {
            dst[i] = p->buf[p->read_pos];
            p->read_pos = (p->read_pos + 1) % PIPE_BUF_SIZE;
        }
    }
    p->count -= to_read;

    spin_unlock_irqrestore(&p->lock, flags);

    /* Wake writers that may have been blocked on a full buffer */
    wq_wake_one(&p->writers);
    return (isize)to_read;
}

static isize pipe_write(file_t *file, const void *buf, usize count) {
    pipe_t *p = (pipe_t *)file->private_data;
    if (!p) return -1;

    u64 flags = spin_lock_irqsave(&p->lock);

    /* Lazy ring page allocation on first write */
    if (!p->buf && count > 0) {
        spin_unlock_irqrestore(&p->lock, flags);
        u64 page_phys = pmm_alloc_page();
        if (!page_phys) return -1;
        void *page_va = vmm_phys_to_virt(page_phys);
        flags = spin_lock_irqsave(&p->lock);
        if (!p->buf) p->buf = (u8 *)page_va;
        else pmm_free_page(page_phys);
    }

    /* Block until space is available */
    while (p->count >= PIPE_BUF_SIZE) {
        if (p->readers_open == 0) {
            spin_unlock_irqrestore(&p->lock, flags);
            return -1;  /* Broken pipe */
        }
        spin_unlock_irqrestore(&p->lock, flags);
        sched_yield();
        flags = spin_lock_irqsave(&p->lock);
    }

    usize space = PIPE_BUF_SIZE - p->count;
    usize to_write = count < space ? count : space;
    const u8 *src = (const u8 *)buf;
    for (usize i = 0; i < to_write; i++) {
        p->buf[p->write_pos] = src[i];
        p->write_pos = (p->write_pos + 1) % PIPE_BUF_SIZE;
    }
    p->count += to_write;

    spin_unlock_irqrestore(&p->lock, flags);

    /* Wake readers that may have been blocking */
    wq_wake_one(&p->readers);
    return (isize)to_write;
}

static int pipe_poll_read(file_t *file) {
    pipe_t *p = (pipe_t *)file->private_data;
    if (!p) return 0;
    u64 flags = spin_lock_irqsave(&p->lock);
    int ev = 0;
    if (p->count > 0) ev |= POLLIN;
    if (p->writers_open == 0) ev |= POLLHUP | POLLIN;
    spin_unlock_irqrestore(&p->lock, flags);
    return ev;
}

static int pipe_poll_write(file_t *file) {
    pipe_t *p = (pipe_t *)file->private_data;
    if (!p) return 0;
    u64 flags = spin_lock_irqsave(&p->lock);
    int ev = 0;
    if (p->readers_open == 0) ev |= POLLERR | POLLHUP;
    else if (p->count < PIPE_BUF_SIZE) ev |= POLLOUT;
    spin_unlock_irqrestore(&p->lock, flags);
    return ev;
}

static int pipe_close_read(file_t *file) {
    pipe_t *p = (pipe_t *)file->private_data;
    if (p) {
        u64 flags = spin_lock_irqsave(&p->lock);
        if (p->readers_open > 0) p->readers_open--;
        bool free_now = (p->readers_open == 0 && p->writers_open == 0);
        spin_unlock_irqrestore(&p->lock, flags);

        wq_wake_all(&p->writers);
        if (free_now) pipe_free_obj(p);
    }
    return 0;
}

static int pipe_close_write(file_t *file) {
    pipe_t *p = (pipe_t *)file->private_data;
    if (p) {
        u64 flags = spin_lock_irqsave(&p->lock);
        if (p->writers_open > 0) p->writers_open--;
        bool free_now = (p->readers_open == 0 && p->writers_open == 0);
        spin_unlock_irqrestore(&p->lock, flags);

        wq_wake_all(&p->readers);
        if (free_now) pipe_free_obj(p);
    }
    return 0;
}

static file_operations_t pipe_read_fops = {
    .read  = pipe_read,
    .write = NULL,
    .mmap  = NULL,
    .poll  = pipe_poll_read,
    .close = pipe_close_read,
};

static file_operations_t pipe_write_fops = {
    .read  = NULL,
    .write = pipe_write,
    .mmap  = NULL,
    .poll  = pipe_poll_write,
    .close = pipe_close_write,
};

/* ---- Public API ---- */
int sys_pipe(int fds[2]) {
    pipe_t *p = pipe_alloc_obj();
    if (!p) return -1;
    memset(p, 0, sizeof(*p));
    spin_init_ranked(&p->lock, LOCK_RANK_PIPE, "pipe");
    wq_init(&p->readers);
    wq_init(&p->writers);
    p->readers_open = 1;
    p->writers_open = 1;

    /* Create read-end file */
    file_t *rf = vfs_file_alloc();
    if (!rf) { pipe_free_obj(p); return -1; }
    rf->fops = &pipe_read_fops;
    rf->private_data = p;
    rf->ref_count = 1;
    rf->mount_idx = -1;

    /* Create write-end file */
    file_t *wf = vfs_file_alloc();
    if (!wf) { vfs_file_release(rf); return -1; }
    wf->fops = &pipe_write_fops;
    wf->private_data = p;
    wf->ref_count = 1;
    wf->mount_idx = -1;

    int rfd = fd_alloc(rf);
    if (rfd < 0) {
        vfs_file_release(wf);
        vfs_file_release(rf);
        return -EMFILE;
    }
    int wfd = fd_alloc(wf);
    if (wfd < 0) {
        fd_free(rfd);
        vfs_file_release(wf);
        vfs_file_release(rf);
        return -EMFILE;
    }

    fds[0] = rfd;
    fds[1] = wfd;
    return 0;
}

/* ---- Named FIFOs (mkfifo) ---- */
#define MAX_NAMED_FIFOS 64
#define FIFO_O_ACCMODE  3u
#define FIFO_O_RDONLY   0u
#define FIFO_O_WRONLY   1u
#define FIFO_O_RDWR     2u
#define FIFO_O_NONBLOCK 0x0800u

typedef struct {
    bool   used;
    bool   unlinked;
    char   path[256];
    u32    mode;
    u32    uid;
    u32    gid;
    u64    ino;
    u32    refs;
    pipe_t *pipe;
} named_fifo_t;

static named_fifo_t g_fifos[MAX_NAMED_FIFOS];
static spinlock_t   g_fifo_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_PIPE, "fifo");
static u64          g_fifo_next_ino = 0xF1F00001ULL;

static int fifo_close_rd(file_t *file) {
    named_fifo_t *nf = (named_fifo_t *)file->private_data;
    if (!nf) return 0;
    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    pipe_t *p = nf->pipe;
    spin_unlock_irqrestore(&g_fifo_lock, fl);

    if (p) {
        u64 pf = spin_lock_irqsave(&p->lock);
        if (p->readers_open > 0) p->readers_open--;
        spin_unlock_irqrestore(&p->lock, pf);
        wq_wake_all(&p->writers);
    }

    pipe_t *free_p = NULL;
    fl = spin_lock_irqsave(&g_fifo_lock);
    if (nf->refs > 0) nf->refs--;
    if (nf->unlinked && nf->refs == 0) {
        free_p = nf->pipe;
        memset(nf, 0, sizeof(*nf));
    }
    spin_unlock_irqrestore(&g_fifo_lock, fl);
    if (free_p) pipe_free_obj(free_p);
    return 0;
}

static int fifo_close_wr(file_t *file) {
    named_fifo_t *nf = (named_fifo_t *)file->private_data;
    if (!nf) return 0;
    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    pipe_t *p = nf->pipe;
    spin_unlock_irqrestore(&g_fifo_lock, fl);

    if (p) {
        u64 pf = spin_lock_irqsave(&p->lock);
        if (p->writers_open > 0) p->writers_open--;
        spin_unlock_irqrestore(&p->lock, pf);
        wq_wake_all(&p->readers);
    }

    pipe_t *free_p = NULL;
    fl = spin_lock_irqsave(&g_fifo_lock);
    if (nf->refs > 0) nf->refs--;
    if (nf->unlinked && nf->refs == 0) {
        free_p = nf->pipe;
        memset(nf, 0, sizeof(*nf));
    }
    spin_unlock_irqrestore(&g_fifo_lock, fl);
    if (free_p) pipe_free_obj(free_p);
    return 0;
}

static int fifo_close_rw(file_t *file) {
    named_fifo_t *nf = (named_fifo_t *)file->private_data;
    if (!nf) return 0;
    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    pipe_t *p = nf->pipe;
    spin_unlock_irqrestore(&g_fifo_lock, fl);

    if (p) {
        u64 pf = spin_lock_irqsave(&p->lock);
        if (p->readers_open > 0) p->readers_open--;
        if (p->writers_open > 0) p->writers_open--;
        spin_unlock_irqrestore(&p->lock, pf);
        wq_wake_all(&p->readers);
        wq_wake_all(&p->writers);
    }

    pipe_t *free_p = NULL;
    fl = spin_lock_irqsave(&g_fifo_lock);
    if (nf->refs > 0) nf->refs--;
    if (nf->unlinked && nf->refs == 0) {
        free_p = nf->pipe;
        memset(nf, 0, sizeof(*nf));
    }
    spin_unlock_irqrestore(&g_fifo_lock, fl);
    if (free_p) pipe_free_obj(free_p);
    return 0;
}

static isize fifo_read_op(file_t *file, void *buf, usize count) {
    named_fifo_t *nf = (named_fifo_t *)file->private_data;
    if (!nf || !nf->pipe) return -EPIPE;
    file_t tmp = *file;
    tmp.private_data = nf->pipe;
    if (file->flags & FIFO_O_NONBLOCK) {
        pipe_t *p = nf->pipe;
        u64 pf = spin_lock_irqsave(&p->lock);
        usize avail = p->count;
        u32 wr = p->writers_open;
        spin_unlock_irqrestore(&p->lock, pf);
        if (avail == 0) return (wr == 0) ? 0 : -EAGAIN;
    }
    return pipe_read(&tmp, buf, count);
}

static isize fifo_write_op(file_t *file, const void *buf, usize count) {
    named_fifo_t *nf = (named_fifo_t *)file->private_data;
    if (!nf || !nf->pipe) return -EPIPE;
    file_t tmp = *file;
    tmp.private_data = nf->pipe;
    if (file->flags & FIFO_O_NONBLOCK) {
        pipe_t *p = nf->pipe;
        u64 pf = spin_lock_irqsave(&p->lock);
        usize cnt = p->count;
        u32 rd = p->readers_open;
        spin_unlock_irqrestore(&p->lock, pf);
        if (rd == 0) return -EPIPE;
        if (cnt >= PIPE_BUF_SIZE) return -EAGAIN;
    }
    return pipe_write(&tmp, buf, count);
}

static int fifo_poll_rd(file_t *file) {
    named_fifo_t *nf = (named_fifo_t *)file->private_data;
    if (!nf || !nf->pipe) return 0;
    file_t tmp = *file;
    tmp.private_data = nf->pipe;
    return pipe_poll_read(&tmp);
}

static int fifo_poll_wr(file_t *file) {
    named_fifo_t *nf = (named_fifo_t *)file->private_data;
    if (!nf || !nf->pipe) return 0;
    file_t tmp = *file;
    tmp.private_data = nf->pipe;
    return pipe_poll_write(&tmp);
}

static int fifo_poll_rw(file_t *file) {
    return fifo_poll_rd(file) | fifo_poll_wr(file);
}

static file_operations_t fifo_rd_fops = { .read = fifo_read_op, .write = NULL, .mmap = NULL, .poll = fifo_poll_rd, .close = fifo_close_rd };
static file_operations_t fifo_wr_fops = { .read = NULL, .write = fifo_write_op, .mmap = NULL, .poll = fifo_poll_wr, .close = fifo_close_wr };
static file_operations_t fifo_rw_fops = { .read = fifo_read_op, .write = fifo_write_op, .mmap = NULL, .poll = fifo_poll_rw, .close = fifo_close_rw };

int fifo_create(const char *canon_path, u32 mode, u32 uid, u32 gid) {
    if (!canon_path || !canon_path[0]) return -EINVAL;
    usize plen = strlen(canon_path);
    if (plen >= sizeof(g_fifos[0].path)) return -ENAMETOOLONG;
    pipe_t *p = pipe_alloc_obj();
    if (!p) return -ENOMEM;
    memset(p, 0, sizeof(*p));
    spin_init_ranked(&p->lock, LOCK_RANK_PIPE, "fifo_pipe");
    wq_init(&p->readers);
    wq_init(&p->writers);

    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    int free_idx = -1;
    for (int i = 0; i < MAX_NAMED_FIFOS; i++) {
        if (g_fifos[i].used && !g_fifos[i].unlinked && strcmp(g_fifos[i].path, canon_path) == 0) {
            spin_unlock_irqrestore(&g_fifo_lock, fl);
            pipe_free_obj(p);
            return -EEXIST;
        }
        if (!g_fifos[i].used && free_idx < 0) free_idx = i;
    }
    if (free_idx < 0) {
        spin_unlock_irqrestore(&g_fifo_lock, fl);
        pipe_free_obj(p);
        return -ENOSPC;
    }
    named_fifo_t *nf = &g_fifos[free_idx];
    nf->used = true;
    nf->unlinked = false;
    memcpy(nf->path, canon_path, plen + 1);
    nf->mode = (mode & 0777u) ? (mode & 0777u) : 0644u;
    nf->uid = uid;
    nf->gid = gid;
    nf->ino = g_fifo_next_ino++;
    nf->refs = 0;
    nf->pipe = p;
    spin_unlock_irqrestore(&g_fifo_lock, fl);
    return 0;
}

bool fifo_exists(const char *canon_path) {
    if (!canon_path) return false;
    bool found = false;
    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    for (int i = 0; i < MAX_NAMED_FIFOS; i++) {
        if (g_fifos[i].used && !g_fifos[i].unlinked && strcmp(g_fifos[i].path, canon_path) == 0) {
            found = true;
            break;
        }
    }
    spin_unlock_irqrestore(&g_fifo_lock, fl);
    return found;
}

bool fifo_stat(const char *canon_path, u32 *mode_out, u32 *uid_out, u32 *gid_out, u64 *ino_out) {
    if (!canon_path) return false;
    bool found = false;
    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    for (int i = 0; i < MAX_NAMED_FIFOS; i++) {
        if (g_fifos[i].used && !g_fifos[i].unlinked && strcmp(g_fifos[i].path, canon_path) == 0) {
            if (mode_out) *mode_out = YAM_S_IFIFO | (g_fifos[i].mode & 0777u);
            if (uid_out) *uid_out = g_fifos[i].uid;
            if (gid_out) *gid_out = g_fifos[i].gid;
            if (ino_out) *ino_out = g_fifos[i].ino;
            found = true;
            break;
        }
    }
    spin_unlock_irqrestore(&g_fifo_lock, fl);
    return found;
}

int fifo_open(const char *canon_path, u32 open_flags) {
    if (!canon_path) return -ENOENT;
    u32 acc = open_flags & FIFO_O_ACCMODE;
    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    named_fifo_t *nf = NULL;
    for (int i = 0; i < MAX_NAMED_FIFOS; i++) {
        if (g_fifos[i].used && !g_fifos[i].unlinked && strcmp(g_fifos[i].path, canon_path) == 0) {
            nf = &g_fifos[i];
            break;
        }
    }
    if (!nf || !nf->pipe) {
        spin_unlock_irqrestore(&g_fifo_lock, fl);
        return -ENOENT;
    }
    nf->refs++;
    pipe_t *p = nf->pipe;
    spin_unlock_irqrestore(&g_fifo_lock, fl);

    /* nf->refs keeps nf and p alive while updating p->*_open without nesting LOCK_RANK_PIPE. */
    u64 pf = spin_lock_irqsave(&p->lock);
    if (acc == FIFO_O_RDONLY || acc == FIFO_O_RDWR) p->readers_open++;
    if (acc == FIFO_O_WRONLY || acc == FIFO_O_RDWR) p->writers_open++;
    spin_unlock_irqrestore(&p->lock, pf);

    file_t *f = vfs_file_alloc();
    if (!f) {
        file_t dummy;
        dummy.private_data = nf;
        if (acc == FIFO_O_RDONLY) fifo_close_rd(&dummy);
        else if (acc == FIFO_O_WRONLY) fifo_close_wr(&dummy);
        else fifo_close_rw(&dummy);
        return -ENOMEM;
    }
    f->fops = (acc == FIFO_O_RDONLY) ? &fifo_rd_fops :
              (acc == FIFO_O_WRONLY) ? &fifo_wr_fops : &fifo_rw_fops;
    f->private_data = nf;
    f->ref_count = 1;
    f->mount_idx = -1;
    f->flags = open_flags;
    strncpy(f->path, canon_path, sizeof(f->path) - 1);
    f->path[sizeof(f->path) - 1] = 0;

    int fd = fd_alloc(f);
    if (fd < 0) {
        vfs_file_release(f);
        return -EMFILE;
    }
    return fd;
}

int fifo_unlink(const char *canon_path) {
    if (!canon_path) return -ENOENT;
    pipe_t *free_p = NULL;
    bool found = false;
    u64 fl = spin_lock_irqsave(&g_fifo_lock);
    for (int i = 0; i < MAX_NAMED_FIFOS; i++) {
        if (g_fifos[i].used && !g_fifos[i].unlinked && strcmp(g_fifos[i].path, canon_path) == 0) {
            found = true;
            g_fifos[i].unlinked = true;
            if (g_fifos[i].refs == 0) {
                free_p = g_fifos[i].pipe;
                memset(&g_fifos[i], 0, sizeof(g_fifos[i]));
            }
            break;
        }
    }
    spin_unlock_irqrestore(&g_fifo_lock, fl);
    if (free_p) pipe_free_obj(free_p);
    return found ? 0 : -ENOENT;
}
