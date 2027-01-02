/* ============================================================================
 * YamKernel — YamRing (io_uring-style Lockless SQE/CQE Batching) & sendfile
 * ============================================================================ */
#include "yamring.h"
#include "../fs/vfs.h"
#include "../fs/poll.h"
#include "../net/net.h"
#include "../net/net_socket.h"
#include "../mem/pmm.h"
#include "../mem/vmm.h"
#include "../mem/heap.h"
#include "../sched/sched.h"
#include "../sched/wait.h"
#include "../cpu/msr.h"
#include "../cpu/percpu.h"
#include "../cpu/tsc.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../nexus/graph.h"

#define YAMRING_MAX_RINGS     32
#define YAMRING_MAX_FIXED_BUF 64
#define YAMRING_MAX_PENDING   512

typedef struct {
    bool                 active;
    yamring_sqe_t        sqe;
    u64                  deadline_ns;
} yamring_pending_t;

typedef struct {
    bool                  active;
    u64                   phys_base;
    usize                 ring_pages;
    u64                   user_vaddr;
    yamring_shared_hdr_t *hdr;
    yamring_sqe_t        *sqes;
    yamring_cqe_t        *cqes;
    u32                   sq_entries;
    u32                   cq_entries;

    yamring_iovec_t       fixed_bufs[YAMRING_MAX_FIXED_BUF];
    u32                   fixed_buf_count;

    yamring_pending_t     pending[YAMRING_MAX_PENDING];
    u32                   pending_count;
    spinlock_t            lock;
} yamring_ctx_t;

static yamring_ctx_t g_rings[YAMRING_MAX_RINGS];
static spinlock_t    g_rings_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_YAMRING, "yamrings");

/* Helpers from syscall.c to access socket fds uniformly */
extern int  socket_file_tcp_fd(file_t *f);
extern int  socket_wrap_tcp_fd_public(int tcp_fd, bool nonblock);

#define YR_USER_LIMIT 0x0000800000000000ULL

extern i64 uaccess_copy_safe(void *dst, const void *src, u64 len, u64 *fixup_slot, int use_smap);

static bool yr_user_range_ok(u64 addr, usize len) {
    if (len == 0) return true;
    if (!addr || addr < 0x1000ULL || addr >= YR_USER_LIMIT) return false;
    return (u64)len <= YR_USER_LIMIT - addr;
}

static i64 yr_copy_from_user(void *dst, u64 usrc, usize len) {
    if (!dst || len == 0) return 0;
    if (!yr_user_range_ok(usrc, len)) return -14;
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    if (percpu_is_ready()) {
        return uaccess_copy_safe(dst, (const void *)usrc, (u64)len,
                                 &this_cpu()->uaccess_fixup_rip, use_smap) == 0 ? 0 : -14;
    }
    if (use_smap) __asm__ volatile ("stac" ::: "memory");
    memcpy(dst, (const void *)usrc, len);
    if (use_smap) __asm__ volatile ("clac" ::: "memory");
    return 0;
}

static i64 yr_copy_to_user(u64 udst, const void *src, usize len) {
    if (!src || len == 0) return 0;
    if (!yr_user_range_ok(udst, len)) return -14;
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    if (percpu_is_ready()) {
        return uaccess_copy_safe((void *)udst, src, (u64)len,
                                 &this_cpu()->uaccess_fixup_rip, use_smap) == 0 ? 0 : -14;
    }
    if (use_smap) __asm__ volatile ("stac" ::: "memory");
    memcpy((void *)udst, src, len);
    if (use_smap) __asm__ volatile ("clac" ::: "memory");
    return 0;
}

static void yr_post_cqe(yamring_ctx_t *ctx, u64 user_data, i32 res, u32 flags) {
    yamring_shared_hdr_t *h = ctx->hdr;
    u32 tail = __atomic_load_n(&h->cq_tail, __ATOMIC_RELAXED);
    u32 head = __atomic_load_n(&h->cq_head, __ATOMIC_ACQUIRE);
    if (tail - head >= ctx->cq_entries) {
        h->dropped++;
        return;
    }
    yamring_cqe_t *c = &ctx->cqes[tail & (ctx->cq_entries - 1u)];
    c->user_data = user_data;
    c->res = res;
    c->flags = flags;
    __atomic_store_n(&h->cq_tail, tail + 1u, __ATOMIC_RELEASE);
    h->total_completed++;
}

static i64 yr_sendfile_kernel(int out_fd, int in_fd, i64 *io_off, usize count) {
    file_t *fout = fd_get_ref(out_fd);
    file_t *fin = fd_get_ref(in_fd);
    if (!fout || !fin) {
        if (fout) vfs_file_release(fout);
        if (fin) vfs_file_release(fin);
        return -EBADF;
    }

    u8 kbuf[4096];
    usize total = 0;
    int tcp_out = socket_file_tcp_fd(fout);
    task_t *cur = sched_current();
    if (cur && cur->cap_enforced) {
        yam_cap_slot_t out_slot = (tcp_out >= 0) ? YAM_CAP_NET : YAM_CAP_VFS;
        if (!yamgraph_task_check_cap(cur, out_slot, YAM_PERM_WRITE) ||
            !yamgraph_task_check_cap(cur, YAM_CAP_VFS, YAM_PERM_READ)) {
            vfs_file_release(fout);
            vfs_file_release(fin);
            return -EPERM;
        }
    }
    usize saved_pos = fin->offset;
    if (io_off) fin->offset = (usize)(*io_off);

    while (total < count) {
        usize chunk = count - total;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        isize r = sys_read(in_fd, kbuf, chunk);
        if (r <= 0) break;

        isize w = 0;
        if (tcp_out >= 0) {
            w = tcp_send(tcp_out, kbuf, (usize)r);
        } else if (fout->fops && fout->fops->write) {
            w = fout->fops->write(fout, kbuf, (usize)r);
        } else {
            w = -EINVAL;
        }
        if (w <= 0) {
            if (total == 0) total = (usize)(w < 0 ? w : -EAGAIN);
            break;
        }
        total += (usize)w;
        if ((usize)w < (usize)r) break;
    }

    if (io_off) {
        *io_off = (i64)fin->offset;
        fin->offset = saved_pos;
    }

    vfs_file_release(fout);
    vfs_file_release(fin);
    return (i64)total;
}

i64 sys_sendfile(int out_fd, int in_fd, u64 uoffset, usize count) {
    i64 off = 0;
    if (uoffset && yr_copy_from_user(&off, uoffset, sizeof(off)) != 0) return -14;
    i64 rc = yr_sendfile_kernel(out_fd, in_fd, uoffset ? &off : NULL, count);
    if (uoffset && rc >= 0 && yr_copy_to_user(uoffset, &off, sizeof(off)) != 0) return -14;
    return rc;
}

static bool yr_is_pipe_like(file_t *f) {
    if (!f) return false;
    if (f->mount_idx == -1 && !f->dentry && socket_file_tcp_fd(f) < 0 &&
        f->path[0] == '\0') {
        return true;
    }
    if (f->fops && f->fops->poll && f->mount_idx == -1 && f->path[0] == '/') {
        /* Named FIFOs store canonical path and mount_idx == -1 */
        return true;
    }
    return false;
}

static i64 yr_copy_loop(int fd_in, i64 *io_off_in, int fd_out, i64 *io_off_out,
                        usize len, bool require_pipe) {
    if (len == 0) return 0;
    file_t *fin = fd_get_ref(fd_in);
    file_t *fout = fd_get_ref(fd_out);
    if (!fin || !fout) {
        if (fin) vfs_file_release(fin);
        if (fout) vfs_file_release(fout);
        return -EBADF;
    }
    bool in_pipe = yr_is_pipe_like(fin);
    bool out_pipe = yr_is_pipe_like(fout);
    if (require_pipe && !in_pipe && !out_pipe) {
        vfs_file_release(fin);
        vfs_file_release(fout);
        return -EINVAL;
    }
    if (require_pipe && ((in_pipe && io_off_in) || (out_pipe && io_off_out))) {
        vfs_file_release(fin);
        vfs_file_release(fout);
        return -ESPIPE;
    }
    if (!require_pipe && (io_off_in && *io_off_in < 0)) {
        vfs_file_release(fin);
        vfs_file_release(fout);
        return -EINVAL;
    }
    if (!require_pipe && (io_off_out && *io_off_out < 0)) {
        vfs_file_release(fin);
        vfs_file_release(fout);
        return -EINVAL;
    }
    task_t *cur = sched_current();
    if (cur && cur->cap_enforced) {
        if (!yamgraph_task_check_cap(cur, YAM_CAP_VFS, YAM_PERM_READ) ||
            !yamgraph_task_check_cap(cur, YAM_CAP_VFS, YAM_PERM_WRITE)) {
            vfs_file_release(fin);
            vfs_file_release(fout);
            return -EPERM;
        }
    }

    u8 kbuf[4096];
    usize total = 0;
    i64 cur_in = io_off_in ? *io_off_in : 0;
    i64 cur_out = io_off_out ? *io_off_out : 0;

    while (total < len) {
        usize chunk = len - total;
        if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
        isize r = io_off_in
                  ? sys_pread64(fd_in, kbuf, chunk, (u64)cur_in)
                  : sys_read(fd_in, kbuf, chunk);
        if (r < 0) {
            if (total == 0) {
                vfs_file_release(fin);
                vfs_file_release(fout);
                return r;
            }
            break;
        }
        if (r == 0) break;

        isize w = 0;
        if (io_off_out) {
            w = sys_pwrite64(fd_out, kbuf, (usize)r, (u64)cur_out);
        } else if (fout->fops && fout->fops->write) {
            w = fout->fops->write(fout, kbuf, (usize)r);
        } else {
            w = sys_write(fd_out, kbuf, (usize)r);
        }
        if (w <= 0) {
            if (total == 0) {
                vfs_file_release(fin);
                vfs_file_release(fout);
                return (w < 0) ? w : -EAGAIN;
            }
            break;
        }
        if (io_off_in) cur_in += w;
        if (io_off_out) cur_out += w;
        total += (usize)w;
        if ((usize)w < (usize)r) break;
    }

    if (io_off_in) *io_off_in = cur_in;
    if (io_off_out) *io_off_out = cur_out;
    vfs_file_release(fin);
    vfs_file_release(fout);
    return (i64)total;
}

i64 sys_copy_file_range(int fd_in, u64 uoff_in, int fd_out, u64 uoff_out, usize len, u32 flags) {
    if (flags != 0) return -EINVAL;
    i64 off_in = 0, off_out = 0;
    if (uoff_in && yr_copy_from_user(&off_in, uoff_in, sizeof(off_in)) != 0) return -14;
    if (uoff_out && yr_copy_from_user(&off_out, uoff_out, sizeof(off_out)) != 0) return -14;
    i64 rc = yr_copy_loop(fd_in, uoff_in ? &off_in : NULL, fd_out, uoff_out ? &off_out : NULL, len, false);
    if (rc >= 0) {
        if (uoff_in && yr_copy_to_user(uoff_in, &off_in, sizeof(off_in)) != 0) return -14;
        if (uoff_out && yr_copy_to_user(uoff_out, &off_out, sizeof(off_out)) != 0) return -14;
    }
    return rc;
}

extern i64 net_splice_tcp_sockets(int src_tcp_fd, int dst_tcp_fd, usize len, u32 flags);

i64 sys_splice(int fd_in, u64 uoff_in, int fd_out, u64 uoff_out, usize len, u32 flags) {
    file_t *fin = fd_get_ref(fd_in);
    file_t *fout = fd_get_ref(fd_out);
    if (fin && fout) {
        int src_tfd = socket_file_tcp_fd(fin);
        int dst_tfd = socket_file_tcp_fd(fout);
        if (src_tfd >= 0 && dst_tfd >= 0) {
            if (uoff_in || uoff_out) {
                vfs_file_release(fin);
                vfs_file_release(fout);
                return -ESPIPE;
            }
            task_t *cur = sched_current();
            if (cur && cur->cap_enforced) {
                if (!yamgraph_task_check_cap(cur, YAM_CAP_NET, YAM_PERM_READ) ||
                    !yamgraph_task_check_cap(cur, YAM_CAP_NET, YAM_PERM_WRITE)) {
                    vfs_file_release(fin);
                    vfs_file_release(fout);
                    return -EPERM;
                }
            }
            i64 src_rc = net_splice_tcp_sockets(src_tfd, dst_tfd, len, flags);
            vfs_file_release(fin);
            vfs_file_release(fout);
            return src_rc;
        }
    }
    if (fin) vfs_file_release(fin);
    if (fout) vfs_file_release(fout);

    i64 off_in = 0, off_out = 0;
    if (uoff_in && yr_copy_from_user(&off_in, uoff_in, sizeof(off_in)) != 0) return -14;
    if (uoff_out && yr_copy_from_user(&off_out, uoff_out, sizeof(off_out)) != 0) return -14;
    i64 rc = yr_copy_loop(fd_in, uoff_in ? &off_in : NULL, fd_out, uoff_out ? &off_out : NULL, len, true);
    if (rc >= 0) {
        if (uoff_in && yr_copy_to_user(uoff_in, &off_in, sizeof(off_in)) != 0) return -14;
        if (uoff_out && yr_copy_to_user(uoff_out, &off_out, sizeof(off_out)) != 0) return -14;
    }
    return rc;
}

static bool yr_try_exec_sqe(yamring_ctx_t *ctx, const yamring_sqe_t *sqe, i32 *res_out) {
    u64 buf_addr = sqe->addr;
    u32 buf_len = sqe->len;
    if ((sqe->flags & YAMRING_SQE_FIXED_BUF) && sqe->buf_index < ctx->fixed_buf_count) {
        buf_addr = ctx->fixed_bufs[sqe->buf_index].base;
        if (buf_len == 0 || buf_len > ctx->fixed_bufs[sqe->buf_index].len) {
            buf_len = (u32)ctx->fixed_bufs[sqe->buf_index].len;
        }
    }

    switch (sqe->opcode) {
        case YAMRING_OP_NOP:
            *res_out = 0;
            return true;

        case YAMRING_OP_CLOSE:
            *res_out = sys_close(sqe->fd);
            return true;

        case YAMRING_OP_ACCEPT: {
            file_t *f = fd_get_ref(sqe->fd);
            if (!f) { *res_out = -EBADF; return true; }
            int tfd = socket_file_tcp_fd(f);
            vfs_file_release(f);
            if (tfd < 0) { *res_out = -EINVAL; return true; }

            bool was_nb = tcp_is_nonblock(tfd);
            tcp_set_nonblock(tfd, true);
            int c_tcp = tcp_accept(tfd);
            tcp_set_nonblock(tfd, was_nb);
            if (c_tcp == -EAGAIN) return false;
            if (c_tcp < 0) { *res_out = c_tcp; return true; }
            int cfd = socket_wrap_tcp_fd_public(c_tcp, true);
            *res_out = cfd;
            return true;
        }

        case YAMRING_OP_RECV: {
            file_t *f = fd_get_ref(sqe->fd);
            if (!f) { *res_out = -EBADF; return true; }
            int tfd = socket_file_tcp_fd(f);
            vfs_file_release(f);
            if (tfd < 0) { *res_out = -EINVAL; return true; }
            if (tcp_available(tfd) <= 0 && !tcp_peer_closed(tfd)) {
                return false;
            }
            if (buf_len > 0 && !buf_addr) { *res_out = -14; return true; }
            u8 tmp[4096];
            usize want = buf_len > sizeof(tmp) ? sizeof(tmp) : buf_len;
            bool was_nb = tcp_is_nonblock(tfd);
            tcp_set_nonblock(tfd, true);
            int r = tcp_recv(tfd, tmp, want);
            tcp_set_nonblock(tfd, was_nb);
            if (r == -EAGAIN) return false;
            if (r > 0 && buf_addr) {
                if (yr_copy_to_user(buf_addr, tmp, (usize)r) != 0) {
                    *res_out = -14;
                    return true;
                }
            }
            *res_out = r;
            return true;
        }

        case YAMRING_OP_SEND: {
            file_t *f = fd_get_ref(sqe->fd);
            if (!f) { *res_out = -EBADF; return true; }
            int tfd = socket_file_tcp_fd(f);
            vfs_file_release(f);
            if (tfd < 0) { *res_out = -EINVAL; return true; }
            if (buf_len > 0 && !buf_addr) { *res_out = -14; return true; }
            u8 kbuf[4096];
            usize total = 0;
            while (total < buf_len) {
                usize chunk = buf_len - total;
                if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
                if (yr_copy_from_user(kbuf, buf_addr + total, chunk) != 0) {
                    *res_out = total > 0 ? (i32)total : -14;
                    return true;
                }
                int w = tcp_send(tfd, kbuf, chunk);
                if (w <= 0) {
                    if (total == 0) total = (usize)w;
                    break;
                }
                total += (usize)w;
            }
            *res_out = (i32)total;
            return true;
        }

        case YAMRING_OP_READ: {
            if (buf_len > 0 && !buf_addr) { *res_out = -14; return true; }
            u8 tmp[4096];
            if (sqe->flags & YAMRING_SQE_OFFSET) {
                usize total = 0;
                u64 off = sqe->addr2;
                while (total < buf_len) {
                    usize chunk = buf_len - total;
                    if (chunk > sizeof(tmp)) chunk = sizeof(tmp);
                    isize r = sys_pread64(sqe->fd, tmp, chunk, off + total);
                    if (r < 0) {
                        *res_out = (total > 0) ? (i32)total : (i32)r;
                        return true;
                    }
                    if (r == 0) break;
                    if (yr_copy_to_user(buf_addr + total, tmp, (usize)r) != 0) {
                        *res_out = (total > 0) ? (i32)total : -14;
                        return true;
                    }
                    total += (usize)r;
                    if ((usize)r < chunk) break;
                }
                *res_out = (i32)total;
                return true;
            }
            usize want = buf_len > sizeof(tmp) ? sizeof(tmp) : buf_len;
            isize r = sys_read(sqe->fd, tmp, want);
            if (r == -EAGAIN) return false;
            if (r > 0 && buf_addr) {
                if (yr_copy_to_user(buf_addr, tmp, (usize)r) != 0) {
                    *res_out = -14;
                    return true;
                }
            }
            *res_out = (i32)r;
            return true;
        }

        case YAMRING_OP_WRITE: {
            u8 kbuf[4096];
            if (sqe->flags & YAMRING_SQE_OFFSET) {
                if (buf_len > 0 && !buf_addr) { *res_out = -14; return true; }
                usize total = 0;
                u64 off = sqe->addr2;
                while (total < buf_len) {
                    usize chunk = buf_len - total;
                    if (chunk > sizeof(kbuf)) chunk = sizeof(kbuf);
                    if (yr_copy_from_user(kbuf, buf_addr + total, chunk) != 0) {
                        *res_out = (total > 0) ? (i32)total : -14;
                        return true;
                    }
                    isize w = sys_pwrite64(sqe->fd, kbuf, chunk, off + total);
                    if (w <= 0) {
                        *res_out = (total > 0) ? (i32)total : (i32)w;
                        return true;
                    }
                    total += (usize)w;
                    if ((usize)w < chunk) break;
                }
                *res_out = (i32)total;
                return true;
            }
            usize want = buf_len > sizeof(kbuf) ? sizeof(kbuf) : buf_len;
            if (want > 0) {
                if (!buf_addr) { *res_out = -14; return true; }
                if (yr_copy_from_user(kbuf, buf_addr, want) != 0) { *res_out = -14; return true; }
            }
            *res_out = (i32)sys_write(sqe->fd, kbuf, want);
            return true;
        }

        case YAMRING_OP_FSYNC:
            *res_out = (i32)sys_fdatasync(sqe->fd);
            return true;

        case YAMRING_OP_SENDFILE: {
            int in_fd = (int)sqe->addr;
            i64 off = (i64)sqe->addr2;
            i64 rc = yr_sendfile_kernel(sqe->fd, in_fd, (sqe->addr2 != (u64)-1) ? &off : NULL, buf_len);
            *res_out = (i32)rc;
            return true;
        }

        case YAMRING_OP_POLL_ADD: {
            file_t *f = fd_get_ref(sqe->fd);
            if (!f) { *res_out = -EBADF; return true; }
            int pr = (f->fops && f->fops->poll) ? f->fops->poll(f) : (int)(POLLIN | POLLOUT);
            vfs_file_release(f);
            u32 want = sqe->rw_flags ? sqe->rw_flags : (POLLIN | POLLERR | POLLHUP);
            u32 hit = (u32)pr & (want | POLLERR | POLLHUP);
            if (hit == 0) return false;
            *res_out = (i32)hit;
            return true;
        }

        default:
            *res_out = -EINVAL;
            return true;
    }
}

static int yamring_file_close(file_t *file) {
    yamring_ctx_t *ctx = (yamring_ctx_t *)file->private_data;
    if (!ctx) return 0;
    u64 fl = spin_lock_irqsave(&g_rings_lock);
    if (ctx->active) {
        if (ctx->phys_base) pmm_free_pages(ctx->phys_base, ctx->ring_pages);
        memset(ctx, 0, sizeof(*ctx));
    }
    file->private_data = NULL;
    spin_unlock_irqrestore(&g_rings_lock, fl);
    return 0;
}

static int yamring_file_poll(file_t *file) {
    yamring_ctx_t *ctx = (yamring_ctx_t *)file->private_data;
    if (!ctx || !ctx->active || !ctx->hdr) return 0;
    u32 head = __atomic_load_n(&ctx->hdr->cq_head, __ATOMIC_ACQUIRE);
    u32 tail = __atomic_load_n(&ctx->hdr->cq_tail, __ATOMIC_ACQUIRE);
    return (tail != head) ? (int)POLLIN : 0;
}

static file_operations_t g_yamring_fops = {
    .read = NULL,
    .write = NULL,
    .mmap = NULL,
    .poll = yamring_file_poll,
    .close = yamring_file_close,
};

void yamring_init(void) {
    memset(g_rings, 0, sizeof(g_rings));
}

i64 sys_yamring_setup(u32 entries, u64 uparams) {
    if (!uparams) return -EINVAL;
    if (!yr_user_range_ok(uparams, sizeof(yamring_params_t))) return -14;
    task_t *cur_cap = sched_current();
    if (cur_cap && cur_cap->cap_enforced &&
        !yamgraph_task_check_cap(cur_cap, YAM_CAP_VFS, YAM_PERM_READ)) {
        return -EPERM;
    }
    if (entries < 16) entries = 16;
    if (entries > 4096) entries = 4096;
    u32 pow2 = 16;
    while (pow2 < entries) pow2 <<= 1;

    u32 sq_entries = pow2;
    u32 cq_entries = pow2 * 2u;
    usize hdr_sz = (sizeof(yamring_shared_hdr_t) + 63u) & ~63u;
    usize sq_sz  = (usize)sq_entries * sizeof(yamring_sqe_t);
    usize cq_sz  = (usize)cq_entries * sizeof(yamring_cqe_t);
    usize total_bytes = hdr_sz + sq_sz + cq_sz;
    usize pages = (total_bytes + PAGE_SIZE - 1) / PAGE_SIZE;

    u64 phys = pmm_alloc_pages(pages);
    if (!phys) return -ENOMEM;
    u8 *kva = (u8 *)vmm_phys_to_virt(phys);
    memset(kva, 0, pages * PAGE_SIZE);

    task_t *cur = sched_current();
    if (!cur || !cur->mm) {
        pmm_free_pages(phys, pages);
        return -EINVAL;
    }
    u64 uaddr = vmm_map_shared_phys(cur->mm, phys, pages);
    if (!uaddr) {
        pmm_free_pages(phys, pages);
        return -ENOMEM;
    }

    u64 fl = spin_lock_irqsave(&g_rings_lock);
    yamring_ctx_t *ctx = NULL;
    for (int i = 0; i < YAMRING_MAX_RINGS; i++) {
        if (!g_rings[i].active) { ctx = &g_rings[i]; break; }
    }
    if (!ctx) {
        spin_unlock_irqrestore(&g_rings_lock, fl);
        pmm_free_pages(phys, pages);
        return -ENOMEM;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->active = true;
    ctx->phys_base = phys;
    ctx->ring_pages = pages;
    ctx->user_vaddr = uaddr;
    ctx->hdr = (yamring_shared_hdr_t *)kva;
    ctx->sqes = (yamring_sqe_t *)(kva + hdr_sz);
    ctx->cqes = (yamring_cqe_t *)(kva + hdr_sz + sq_sz);
    ctx->sq_entries = sq_entries;
    ctx->cq_entries = cq_entries;
    ctx->hdr->sq_entries = sq_entries;
    ctx->hdr->sq_mask = sq_entries - 1u;
    ctx->hdr->cq_entries = cq_entries;
    ctx->hdr->cq_mask = cq_entries - 1u;
    spin_init_ranked(&ctx->lock, LOCK_RANK_YAMRING, "yamring_ctx");
    spin_unlock_irqrestore(&g_rings_lock, fl);

    file_t *f = vfs_file_alloc();
    if (!f) {
        yamring_file_close(&(file_t){ .private_data = ctx });
        return -ENOMEM;
    }
    f->fops = &g_yamring_fops;
    f->private_data = ctx;
    f->ref_count = 1;
    f->mount_idx = -1;
    strncpy(f->path, "anon_inode:[yamring]", sizeof(f->path) - 1);

    int fd = fd_alloc(f);
    if (fd < 0) {
        vfs_file_release(f);
        return -ENOMEM;
    }

    yamring_params_t p;
    memset(&p, 0, sizeof(p));
    p.sq_entries = sq_entries;
    p.cq_entries = cq_entries;
    p.ring_pages = (u32)pages;
    p.ring_user_addr = uaddr;
    p.sqes_offset = hdr_sz;
    p.cqes_offset = hdr_sz + sq_sz;
    p.sq_size = sq_sz;
    p.cq_size = cq_sz;
    if (yr_copy_to_user(uparams, &p, sizeof(p)) != 0) {
        fd_free(fd);
        vfs_file_release(f);
        return -14;
    }
    return fd;
}

static u32 yr_drain_pending(yamring_ctx_t *ctx) {
    u32 completed = 0;
    u64 now_ns = clock_monotonic_ns();
    for (u32 i = 0; i < YAMRING_MAX_PENDING; i++) {
        if (!ctx->pending[i].active) continue;
        if (ctx->pending[i].sqe.opcode == YAMRING_OP_TIMEOUT) {
            if (now_ns >= ctx->pending[i].deadline_ns) {
                yr_post_cqe(ctx, ctx->pending[i].sqe.user_data, 0, 0);
                ctx->pending[i].active = false;
                ctx->pending_count--;
                completed++;
            }
            continue;
        }
        i32 res = 0;
        if (yr_try_exec_sqe(ctx, &ctx->pending[i].sqe, &res)) {
            yr_post_cqe(ctx, ctx->pending[i].sqe.user_data, res, 0);
            ctx->pending[i].active = false;
            ctx->pending_count--;
            completed++;
        }
    }
    return completed;
}

i64 sys_yamring_enter(int ring_fd, u32 to_submit, u32 min_complete, u32 flags) {
    (void)flags;
    file_t *rf = fd_get_ref(ring_fd);
    if (!rf || rf->fops != &g_yamring_fops || !rf->private_data) {
        if (rf) vfs_file_release(rf);
        return -EBADF;
    }
    yamring_ctx_t *ctx = (yamring_ctx_t *)rf->private_data;
    yamring_shared_hdr_t *h = ctx->hdr;

    u32 submitted = 0;
    u32 sq_head = __atomic_load_n(&h->sq_head, __ATOMIC_RELAXED);
    u32 sq_tail = __atomic_load_n(&h->sq_tail, __ATOMIC_ACQUIRE);
    u32 avail = sq_tail - sq_head;
    if (avail > ctx->sq_entries) avail = ctx->sq_entries;
    if (to_submit > avail) to_submit = avail;

    while (submitted < to_submit && sq_head != sq_tail && submitted < ctx->sq_entries) {
        yamring_sqe_t sqe = ctx->sqes[sq_head & (ctx->sq_entries - 1u)];
        sq_head++;
        submitted++;
        h->total_submitted++;

        if (sqe.opcode == YAMRING_OP_TIMEOUT) {
            u64 ms = sqe.len;
            if (ms == 0) {
                yr_post_cqe(ctx, sqe.user_data, 0, 0);
            } else {
                bool queued = false;
                for (u32 p = 0; p < YAMRING_MAX_PENDING; p++) {
                    if (!ctx->pending[p].active) {
                        ctx->pending[p].active = true;
                        ctx->pending[p].sqe = sqe;
                        ctx->pending[p].deadline_ns = clock_monotonic_ns() + ms * 1000000ULL;
                        ctx->pending_count++;
                        queued = true;
                        break;
                    }
                }
                if (!queued) yr_post_cqe(ctx, sqe.user_data, -ENOMEM, 0);
            }
            continue;
        }

        i32 res = 0;
        if (yr_try_exec_sqe(ctx, &sqe, &res)) {
            yr_post_cqe(ctx, sqe.user_data, res, 0);
        } else if (sqe.flags & YAMRING_SQE_NONBLOCK) {
            yr_post_cqe(ctx, sqe.user_data, -EAGAIN, 0);
        } else {
            bool queued = false;
            for (u32 p = 0; p < YAMRING_MAX_PENDING; p++) {
                if (!ctx->pending[p].active) {
                    ctx->pending[p].active = true;
                    ctx->pending[p].sqe = sqe;
                    ctx->pending_count++;
                    queued = true;
                    break;
                }
            }
            if (!queued) yr_post_cqe(ctx, sqe.user_data, -EAGAIN, 0);
        }
    }
    __atomic_store_n(&h->sq_head, sq_head, __ATOMIC_RELEASE);

    net_poll();
    if (ctx->pending_count > 0) (void)yr_drain_pending(ctx);

    if (min_complete > 0) {
        for (u32 spin = 0; spin < 2000; spin++) {
            u32 avail = __atomic_load_n(&h->cq_tail, __ATOMIC_ACQUIRE) -
                        __atomic_load_n(&h->cq_head, __ATOMIC_ACQUIRE);
            if (avail >= min_complete) break;
            if (ctx->pending_count == 0) break;
            net_poll();
            (void)yr_drain_pending(ctx);
            avail = __atomic_load_n(&h->cq_tail, __ATOMIC_ACQUIRE) -
                    __atomic_load_n(&h->cq_head, __ATOMIC_ACQUIRE);
            if (avail >= min_complete) break;
            task_sleep_ms(1);
        }
    }

    vfs_file_release(rf);
    return (i64)submitted;
}

i64 sys_yamring_ctl(int ring_fd, u32 op, u64 arg, u32 nr_args) {
    file_t *rf = fd_get_ref(ring_fd);
    if (!rf || rf->fops != &g_yamring_fops || !rf->private_data) {
        if (rf) vfs_file_release(rf);
        return -EBADF;
    }
    yamring_ctx_t *ctx = (yamring_ctx_t *)rf->private_data;
    i64 rc = -EINVAL;

    if (op == YAMRING_CTL_REG_BUFFERS && arg && nr_args <= YAMRING_MAX_FIXED_BUF) {
        yamring_iovec_t tmp[YAMRING_MAX_FIXED_BUF];
        if (nr_args == 0) {
            ctx->fixed_buf_count = 0;
            rc = 0;
        } else if (yr_copy_from_user(tmp, arg, (usize)nr_args * sizeof(yamring_iovec_t)) != 0) {
            rc = -14;
        } else {
            bool ok = true;
            for (u32 i = 0; i < nr_args; i++) {
                if (tmp[i].len > 0 && !yr_user_range_ok(tmp[i].base, (usize)tmp[i].len)) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                memcpy(ctx->fixed_bufs, tmp, (usize)nr_args * sizeof(yamring_iovec_t));
                ctx->fixed_buf_count = nr_args;
                rc = 0;
            } else {
                rc = -14;
            }
        }
    } else if (op == YAMRING_CTL_STATS && arg) {
        u64 stats[2] = { ctx->hdr->total_submitted, ctx->hdr->total_completed };
        rc = (yr_copy_to_user(arg, stats, sizeof(stats)) == 0) ? 0 : -14;
    }

    vfs_file_release(rf);
    return rc;
}
