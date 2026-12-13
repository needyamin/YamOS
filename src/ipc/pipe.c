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

static kmem_cache_t *g_pipe_cache = NULL;

static pipe_t *pipe_alloc_obj(void) {
    if (!g_pipe_cache) {
        g_pipe_cache = kmem_cache_create("pipe_t", sizeof(pipe_t), 16);
    }
    if (g_pipe_cache) return (pipe_t *)kmem_cache_alloc(g_pipe_cache);
    return (pipe_t *)kmalloc(sizeof(pipe_t));
}

static void pipe_free_obj(pipe_t *p) {
    if (!p) return;
    if (p->buf) {
        pmm_free_page(vmm_virt_hhdm_to_phys(p->buf));
        p->buf = NULL;
    }
    if (g_pipe_cache) kmem_cache_free(g_pipe_cache, p);
    else kfree(p);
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
        wq_sleep(&p->readers);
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
        wq_sleep(&p->writers);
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
        return -1;
    }
    int wfd = fd_alloc(wf);
    if (wfd < 0) {
        fd_free(rfd);
        vfs_file_release(wf);
        vfs_file_release(rf);
        return -1;
    }

    fds[0] = rfd;
    fds[1] = wfd;
    return 0;
}
