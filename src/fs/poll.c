/* ============================================================================
 * YamKernel — Poll & O(1) Epoll Implementation (Phase 7)
 * Supports sys_poll + O(1) sys_epoll_{create1,ctl,wait} scaling to 100k+ FDs.
 * ============================================================================ */
#include "poll.h"
#include "vfs.h"
#include "../net/net.h"
#include "../sched/sched.h"
#include "../sched/wait.h"
#include "../cpu/msr.h"
#include "../cpu/percpu.h"
#include "../cpu/tsc.h"
#include "../lib/string.h"
#include "../lib/kprintf.h"
#include "../lib/spinlock.h"
#include "../mem/heap.h"
#include "../mem/pmm.h"
#include "../mem/vmm.h"

extern i64 uaccess_copy_safe(void *dst, const void *src, u64 len, u64 *fixup_slot, int use_smap);

#define POLL_BATCH_SIZE 256u

static int poll_mul_ok(usize a, usize b, usize *out) {
    if (a != 0 && b > (usize)-1 / a) return -1;
    if (out) *out = a * b;
    return 0;
}

static int poll_user_range_ok(u64 addr, usize len) {
    if (len == 0) return 1;
    if (!addr || addr < 0x1000ULL || addr >= 0x0000800000000000ULL) return 0;
    return (u64)len <= 0x0000800000000000ULL - addr;
}

static int poll_copy_from_user(void *dst, const void *usrc, usize len) {
    u64 addr = (u64)(uintptr_t)usrc;
    if (!usrc || len == 0 || addr < 0x1000ULL || addr + len <= addr ||
        addr + len > 0x0000800000000000ULL) {
        return -14;
    }
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    if (percpu_is_ready()) {
        return (uaccess_copy_safe(dst, usrc, (u64)len, &this_cpu()->uaccess_fixup_rip, use_smap) == 0) ? 0 : -14;
    }
    if (use_smap) __asm__ volatile ("stac" ::: "memory");
    memcpy(dst, usrc, len);
    if (use_smap) __asm__ volatile ("clac" ::: "memory");
    return 0;
}

static int poll_copy_to_user(void *udst, const void *src, usize len) {
    u64 addr = (u64)(uintptr_t)udst;
    if (!udst || len == 0 || addr < 0x1000ULL || addr + len <= addr ||
        addr + len > 0x0000800000000000ULL) {
        return -14;
    }
    int use_smap = ((read_cr4() & CR4_SMAP) != 0) ? 1 : 0;
    if (percpu_is_ready()) {
        return (uaccess_copy_safe(udst, src, (u64)len, &this_cpu()->uaccess_fixup_rip, use_smap) == 0) ? 0 : -14;
    }
    if (use_smap) __asm__ volatile ("stac" ::: "memory");
    memcpy(udst, src, len);
    if (use_smap) __asm__ volatile ("clac" ::: "memory");
    return 0;
}

int sys_poll(pollfd_t *fds, u32 nfds, i64 timeout_ms) {
    if (nfds > 0 && !fds) return -1;
    if (nfds > 1048576u) return -22;
    if (nfds > 0) {
        usize total_bytes = 0;
        if (poll_mul_ok((usize)nfds, sizeof(pollfd_t), &total_bytes) != 0) return -22;
        if (!poll_user_range_ok((u64)(uintptr_t)fds, total_bytes)) return -14;
    }

    u64 deadline_ns = 0;
    if (timeout_ms > 0) {
        deadline_ns = clock_monotonic_ns() + (u64)timeout_ms * 1000000ULL;
    }

    for (;;) {
        int ready = 0;
        net_poll();

        for (u32 base = 0; base < nfds; base += POLL_BATCH_SIZE) {
            pollfd_t batch[POLL_BATCH_SIZE];
            u32 chunk = nfds - base;
            if (chunk > POLL_BATCH_SIZE) chunk = POLL_BATCH_SIZE;
            usize chunk_bytes = 0;
            if (poll_mul_ok((usize)chunk, sizeof(pollfd_t), &chunk_bytes) != 0) return -22;

            if (poll_copy_from_user(batch, fds + base, chunk_bytes) != 0) {
                return -14;
            }

            for (u32 i = 0; i < chunk; i++) {
                batch[i].revents = 0;
                if (batch[i].fd < 0) continue;

                file_t *f = fd_get_ref(batch[i].fd);
                if (!f) {
                    batch[i].revents = POLLNVAL;
                    ready++;
                    continue;
                }

                if (f->fops && f->fops->poll) {
                    int result = f->fops->poll(f);
                    if (result > 0) {
                        if (result == 1) {
                            if (batch[i].events & POLLIN)  batch[i].revents |= POLLIN;
                            if (batch[i].events & POLLOUT) batch[i].revents |= POLLOUT;
                        } else {
                            if ((result & (int)POLLIN)  && (batch[i].events & POLLIN))  batch[i].revents |= POLLIN;
                            if ((result & (int)POLLOUT) && (batch[i].events & POLLOUT)) batch[i].revents |= POLLOUT;
                            batch[i].revents |= (u16)(result & (POLLERR | POLLHUP));
                        }
                        if (batch[i].revents) ready++;
                    }
                } else {
                    if (batch[i].events & (POLLIN | POLLOUT)) {
                        batch[i].revents = (u16)(batch[i].events & (POLLIN | POLLOUT));
                        ready++;
                    }
                }
                vfs_file_release(f);
            }

            if (poll_copy_to_user(fds + base, batch, chunk_bytes) != 0) {
                return -14;
            }
        }

        if (ready > 0) return ready;
        if (timeout_ms == 0) return 0;
        if (timeout_ms > 0 && clock_monotonic_ns() >= deadline_ns) return 0;

        task_sleep_ms(1);
    }
}

/* ============================================================================
 * O(1) Epoll Implementation (Up to 131,072 watched FDs per epoll instance)
 * ============================================================================ */
#define EPOLL_MAX_INSTANCES   64
#define EPOLL_MAX_WATCHES     131072u
#define EPOLL_CHUNK_SHIFT     10u
#define EPOLL_CHUNK_SIZE      (1u << EPOLL_CHUNK_SHIFT)
#define EPOLL_NUM_CHUNKS      (EPOLL_MAX_WATCHES / EPOLL_CHUNK_SIZE)
#define EPOLL_HASH_BUCKETS    65536u
#define EPOLL_HASH_MASK       (EPOLL_HASH_BUCKETS - 1u)
#define EPOLL_MAX_POLL_DIRECT 64

typedef struct {
    bool    active;
    bool    in_ready;
    bool    armed;
    bool    is_tcp;
    int     fd;
    file_t *file;
    u32     events;
    u32     pending_revents;
    u64     data;
    i32     hash_next;
    i32     free_next;
    i32     ready_next;
    i32     ready_prev;
} epoll_watch_t;

typedef struct {
    bool           active;
    u32            id;
    epoll_watch_t *chunks[EPOLL_NUM_CHUNKS];
    i32           *fd_buckets;
    i32            free_head;
    u32            alloc_count;
    u32            watch_count;
    i32            ready_head;
    i32            ready_tail;
    u32            ready_count;
    i32            direct_watches[EPOLL_MAX_POLL_DIRECT];
    u32            direct_count;
} epoll_instance_t;

typedef struct {
    i32 ep_idx;
    i32 watch_idx;
} tcp_ep_link_t;

static epoll_instance_t g_epolls[EPOLL_MAX_INSTANCES];
static file_t         **g_tcp_file_chunks[EPOLL_NUM_CHUNKS];
static tcp_ep_link_t   *g_tcp_ep_chunks[EPOLL_NUM_CHUNKS];
static spinlock_t       g_epoll_lock = SPINLOCK_NAMED_INIT(LOCK_RANK_EPOLL, "epoll");

static inline epoll_watch_t *ep_watch_at(epoll_instance_t *ep, i32 idx) {
    if (!ep || idx < 0 || (u32)idx >= EPOLL_MAX_WATCHES) return NULL;
    u32 c = (u32)idx >> EPOLL_CHUNK_SHIFT;
    u32 o = (u32)idx & (EPOLL_CHUNK_SIZE - 1u);
    return ep->chunks[c] ? &ep->chunks[c][o] : NULL;
}

static bool ep_ensure_chunk(epoll_instance_t *ep, u32 c) {
    if (c >= EPOLL_NUM_CHUNKS) return false;
    if (ep->chunks[c]) return true;
    usize bytes = (usize)EPOLL_CHUNK_SIZE * sizeof(epoll_watch_t);
    usize pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    u64 phys = pmm_alloc_pages(pages);
    if (!phys) return false;
    epoll_watch_t *mem = (epoll_watch_t *)vmm_phys_to_virt(phys);
    memset(mem, 0, pages * PAGE_SIZE);
    ep->chunks[c] = mem;
    return true;
}

static bool ep_ensure_tcp_map_chunk(u32 c) {
    if (c >= EPOLL_NUM_CHUNKS) return false;
    if (!g_tcp_file_chunks[c]) {
        usize bytes = (usize)EPOLL_CHUNK_SIZE * sizeof(file_t *);
        usize pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        u64 phys = pmm_alloc_pages(pages);
        if (!phys) return false;
        file_t **mem = (file_t **)vmm_phys_to_virt(phys);
        memset(mem, 0, pages * PAGE_SIZE);
        g_tcp_file_chunks[c] = mem;
    }
    if (!g_tcp_ep_chunks[c]) {
        usize bytes = (usize)EPOLL_CHUNK_SIZE * sizeof(tcp_ep_link_t);
        usize pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        u64 phys = pmm_alloc_pages(pages);
        if (!phys) return false;
        tcp_ep_link_t *mem = (tcp_ep_link_t *)vmm_phys_to_virt(phys);
        for (u32 i = 0; i < EPOLL_CHUNK_SIZE; i++) {
            mem[i].ep_idx = -1;
            mem[i].watch_idx = -1;
        }
        g_tcp_ep_chunks[c] = mem;
    }
    return true;
}

static inline u32 ep_fd_hash(int fd) {
    u32 x = (u32)fd * 2654435761u;
    return (x ^ (x >> 16)) & EPOLL_HASH_MASK;
}

static i32 ep_find_watch_locked(epoll_instance_t *ep, int fd) {
    if (!ep->fd_buckets) return -1;
    u32 b = ep_fd_hash(fd);
    i32 cur = ep->fd_buckets[b];
    while (cur >= 0) {
        epoll_watch_t *w = ep_watch_at(ep, cur);
        if (!w) break;
        if (w->active && w->fd == fd) return cur;
        cur = w->hash_next;
    }
    return -1;
}

static void ep_ready_push_locked(epoll_instance_t *ep, i32 widx, u32 revents) {
    epoll_watch_t *w = ep_watch_at(ep, widx);
    if (!w || !w->active || !w->armed) return;
    w->pending_revents |= revents;
    if (w->in_ready) return;
    w->in_ready = true;
    w->ready_next = -1;
    w->ready_prev = ep->ready_tail;
    if (ep->ready_tail >= 0) {
        epoll_watch_t *tail = ep_watch_at(ep, ep->ready_tail);
        if (tail) tail->ready_next = widx;
    } else {
        ep->ready_head = widx;
    }
    ep->ready_tail = widx;
    ep->ready_count++;
}

static void ep_ready_remove_locked(epoll_instance_t *ep, i32 widx) {
    epoll_watch_t *w = ep_watch_at(ep, widx);
    if (!w || !w->in_ready) return;
    if (w->ready_prev >= 0) {
        epoll_watch_t *p = ep_watch_at(ep, w->ready_prev);
        if (p) p->ready_next = w->ready_next;
    } else {
        ep->ready_head = w->ready_next;
    }
    if (w->ready_next >= 0) {
        epoll_watch_t *n = ep_watch_at(ep, w->ready_next);
        if (n) n->ready_prev = w->ready_prev;
    } else {
        ep->ready_tail = w->ready_prev;
    }
    w->in_ready = false;
    w->ready_next = -1;
    w->ready_prev = -1;
    if (ep->ready_count > 0) ep->ready_count--;
}

static void ep_direct_add_locked(epoll_instance_t *ep, i32 widx) {
    for (u32 i = 0; i < ep->direct_count; i++) {
        if (ep->direct_watches[i] == widx) return;
    }
    if (ep->direct_count < EPOLL_MAX_POLL_DIRECT) {
        ep->direct_watches[ep->direct_count++] = widx;
    }
}

static void ep_direct_del_locked(epoll_instance_t *ep, i32 widx) {
    for (u32 i = 0; i < ep->direct_count; i++) {
        if (ep->direct_watches[i] == widx) {
            ep->direct_watches[i] = ep->direct_watches[--ep->direct_count];
            return;
        }
    }
}

void epoll_init(void) {
    memset(g_epolls, 0, sizeof(g_epolls));
    memset(g_tcp_file_chunks, 0, sizeof(g_tcp_file_chunks));
    memset(g_tcp_ep_chunks, 0, sizeof(g_tcp_ep_chunks));
    tcp_register_notify_hook(epoll_notify_tcp);
}

void epoll_register_tcp_file(int tcp_fd, struct file *f) {
    if (tcp_fd < 0 || (u32)tcp_fd >= EPOLL_MAX_WATCHES) return;
    u64 fl = spin_lock_irqsave(&g_epoll_lock);
    u32 c = (u32)tcp_fd >> EPOLL_CHUNK_SHIFT;
    u32 o = (u32)tcp_fd & (EPOLL_CHUNK_SIZE - 1u);
    if (ep_ensure_tcp_map_chunk(c)) {
        g_tcp_file_chunks[c][o] = f;
    }
    spin_unlock_irqrestore(&g_epoll_lock, fl);
}

void epoll_unregister_tcp_file(int tcp_fd) {
    if (tcp_fd < 0 || (u32)tcp_fd >= EPOLL_MAX_WATCHES) return;
    u64 fl = spin_lock_irqsave(&g_epoll_lock);
    u32 c = (u32)tcp_fd >> EPOLL_CHUNK_SHIFT;
    u32 o = (u32)tcp_fd & (EPOLL_CHUNK_SIZE - 1u);
    if (g_tcp_file_chunks[c]) g_tcp_file_chunks[c][o] = NULL;
    if (g_tcp_ep_chunks[c]) {
        g_tcp_ep_chunks[c][o].ep_idx = -1;
        g_tcp_ep_chunks[c][o].watch_idx = -1;
    }
    spin_unlock_irqrestore(&g_epoll_lock, fl);
}

void epoll_notify_tcp(int tcp_fd, u32 revents) {
    if (tcp_fd < 0 || (u32)tcp_fd >= EPOLL_MAX_WATCHES) return;
    u64 fl = spin_lock_irqsave(&g_epoll_lock);
    u32 c = (u32)tcp_fd >> EPOLL_CHUNK_SHIFT;
    u32 o = (u32)tcp_fd & (EPOLL_CHUNK_SIZE - 1u);
    if (g_tcp_ep_chunks[c]) {
        tcp_ep_link_t link = g_tcp_ep_chunks[c][o];
        if (link.ep_idx >= 0 && link.ep_idx < EPOLL_MAX_INSTANCES &&
            g_epolls[link.ep_idx].active) {
            epoll_instance_t *ep = &g_epolls[link.ep_idx];
            epoll_watch_t *w = ep_watch_at(ep, link.watch_idx);
            if (w && w->active && (revents & (w->events | EPOLLERR | POLLHUP))) {
                ep_ready_push_locked(ep, link.watch_idx, revents & (w->events | EPOLLERR | POLLHUP));
            }
        }
    }
    spin_unlock_irqrestore(&g_epoll_lock, fl);
}

void epoll_notify_file(struct file *f, u32 revents) {
    if (!f) return;
    u64 fl = spin_lock_irqsave(&g_epoll_lock);
    for (int e = 0; e < EPOLL_MAX_INSTANCES; e++) {
        epoll_instance_t *ep = &g_epolls[e];
        if (!ep->active) continue;
        for (u32 i = 0; i < ep->direct_count; i++) {
            i32 widx = ep->direct_watches[i];
            epoll_watch_t *w = ep_watch_at(ep, widx);
            if (w && w->active && w->file == f &&
                (revents & (w->events | EPOLLERR | POLLHUP))) {
                ep_ready_push_locked(ep, widx, revents & (w->events | EPOLLERR | POLLHUP));
            }
        }
    }
    spin_unlock_irqrestore(&g_epoll_lock, fl);
}

static int epoll_file_close(file_t *file) {
    epoll_instance_t *ep = (epoll_instance_t *)file->private_data;
    if (!ep) return 0;
    u64 fl = spin_lock_irqsave(&g_epoll_lock);
    ep->active = false;
    for (u32 c = 0; c < EPOLL_NUM_CHUNKS; c++) {
        if (ep->chunks[c]) {
            usize bytes = (usize)EPOLL_CHUNK_SIZE * sizeof(epoll_watch_t);
            usize pages = (bytes + PAGE_SIZE - 1) / PAGE_SIZE;
            u64 phys = vmm_virt_hhdm_to_phys(ep->chunks[c]);
            pmm_free_pages(phys, pages);
            ep->chunks[c] = NULL;
        }
    }
    if (ep->fd_buckets) {
        usize hbytes = (usize)EPOLL_HASH_BUCKETS * sizeof(i32);
        usize hpages = (hbytes + PAGE_SIZE - 1) / PAGE_SIZE;
        u64 hphys = vmm_virt_hhdm_to_phys(ep->fd_buckets);
        pmm_free_pages(hphys, hpages);
        ep->fd_buckets = NULL;
    }
    ep->watch_count = 0;
    ep->ready_count = 0;
    ep->direct_count = 0;
    file->private_data = NULL;
    spin_unlock_irqrestore(&g_epoll_lock, fl);
    return 0;
}

static int epoll_file_poll(file_t *file) {
    epoll_instance_t *ep = (epoll_instance_t *)file->private_data;
    if (!ep || !ep->active) return 0;
    return ep->ready_count > 0 ? (int)POLLIN : 0;
}

static file_operations_t g_epoll_fops = {
    .read = NULL,
    .write = NULL,
    .mmap = NULL,
    .poll = epoll_file_poll,
    .close = epoll_file_close,
};

/* Helper from syscall.c to inspect whether a file_t wraps a TCP socket */
extern int socket_file_tcp_fd(file_t *f);

int sys_epoll_create1(int flags) {
    u64 fl = spin_lock_irqsave(&g_epoll_lock);
    int idx = -1;
    for (int i = 0; i < EPOLL_MAX_INSTANCES; i++) {
        if (!g_epolls[i].active) { idx = i; break; }
    }
    if (idx < 0) {
        spin_unlock_irqrestore(&g_epoll_lock, fl);
        return -12; /* ENOMEM */
    }
    epoll_instance_t *ep = &g_epolls[idx];
    memset(ep, 0, sizeof(*ep));

    usize hbytes = (usize)EPOLL_HASH_BUCKETS * sizeof(i32);
    usize hpages = (hbytes + PAGE_SIZE - 1) / PAGE_SIZE;
    u64 hphys = pmm_alloc_pages(hpages);
    if (!hphys) {
        spin_unlock_irqrestore(&g_epoll_lock, fl);
        return -12;
    }
    ep->fd_buckets = (i32 *)vmm_phys_to_virt(hphys);
    for (u32 i = 0; i < EPOLL_HASH_BUCKETS; i++) ep->fd_buckets[i] = -1;

    ep->active = true;
    ep->id = (u32)idx;
    ep->free_head = -1;
    ep->ready_head = -1;
    ep->ready_tail = -1;
    (void)ep_ensure_chunk(ep, 0);
    spin_unlock_irqrestore(&g_epoll_lock, fl);

    file_t *f = vfs_file_alloc();
    if (!f) {
        epoll_file_close(&(file_t){ .private_data = ep });
        return -12;
    }
    f->fops = &g_epoll_fops;
    f->private_data = ep;
    f->ref_count = 1;
    f->mount_idx = -1;
    strncpy(f->path, "anon_inode:[eventpoll]", sizeof(f->path) - 1);

    int fd = fd_alloc(f);
    if (fd < 0) {
        vfs_file_release(f);
        return -12;
    }
    if (flags & EPOLL_CLOEXEC) fd_set_flags(fd, 1u);
    return fd;
}

int sys_epoll_ctl(int epfd, int op, int fd, const epoll_event_t *event_u) {
    file_t *epf = fd_get(epfd);
    if (!epf || epf->fops != &g_epoll_fops || !epf->private_data) return -9;
    epoll_instance_t *ep = (epoll_instance_t *)epf->private_data;

    file_t *target = fd_get(fd);
    if (!target && op != EPOLL_CTL_DEL) return -9;

    epoll_event_t ev = {0, 0};
    if (op != EPOLL_CTL_DEL) {
        if (!event_u) return -22;
        if (!poll_user_range_ok((u64)(uintptr_t)event_u, sizeof(ev))) return -14;
        if (poll_copy_from_user(&ev, event_u, sizeof(ev)) != 0) return -14;
    }

    int init_poll = 0;
    if (op != EPOLL_CTL_DEL && target && target->fops && target->fops->poll) {
        init_poll = target->fops->poll(target);
    }
    int tcp_fd = target ? socket_file_tcp_fd(target) : -1;

    u64 fl = spin_lock_irqsave(&g_epoll_lock);
    if (!ep->active) {
        spin_unlock_irqrestore(&g_epoll_lock, fl);
        return -22;
    }

    i32 existing = ep_find_watch_locked(ep, fd);
    if (op == EPOLL_CTL_ADD) {
        if (existing >= 0) {
            spin_unlock_irqrestore(&g_epoll_lock, fl);
            return -17; /* EEXIST */
        }
        i32 widx = -1;
        if (ep->free_head >= 0) {
            widx = ep->free_head;
            epoll_watch_t *fw = ep_watch_at(ep, widx);
            ep->free_head = fw ? fw->free_next : -1;
        } else if (ep->alloc_count < EPOLL_MAX_WATCHES) {
            u32 idx = ep->alloc_count;
            if (!ep_ensure_chunk(ep, idx >> EPOLL_CHUNK_SHIFT)) {
                spin_unlock_irqrestore(&g_epoll_lock, fl);
                return -12;
            }
            widx = (i32)idx;
            ep->alloc_count++;
        } else {
            spin_unlock_irqrestore(&g_epoll_lock, fl);
            return -12;
        }

        epoll_watch_t *w = ep_watch_at(ep, widx);
        memset(w, 0, sizeof(*w));
        w->active = true;
        w->armed = true;
        w->fd = fd;
        w->file = target;
        w->is_tcp = (tcp_fd >= 0);
        w->events = ev.events;
        w->data = ev.data;
        w->ready_next = -1;
        w->ready_prev = -1;
        w->free_next = -1;

        u32 b = ep_fd_hash(fd);
        w->hash_next = ep->fd_buckets[b];
        ep->fd_buckets[b] = widx;
        ep->watch_count++;

        if (tcp_fd >= 0 && (u32)tcp_fd < EPOLL_MAX_WATCHES) {
            u32 tc = (u32)tcp_fd >> EPOLL_CHUNK_SHIFT;
            u32 to = (u32)tcp_fd & (EPOLL_CHUNK_SIZE - 1u);
            if (ep_ensure_tcp_map_chunk(tc)) {
                if (g_tcp_ep_chunks[tc][to].ep_idx >= 0 &&
                    g_tcp_ep_chunks[tc][to].ep_idx != (i32)ep->id) {
                    /* Shared SCM_RIGHTS TCP listener/socket watched by multiple workers */
                    ep_direct_add_locked(ep, widx);
                } else {
                    g_tcp_ep_chunks[tc][to].ep_idx = (i32)ep->id;
                    g_tcp_ep_chunks[tc][to].watch_idx = widx;
                }
            }
        } else {
            ep_direct_add_locked(ep, widx);
        }

        u32 ready_mask = (u32)init_poll & (ev.events | EPOLLERR | EPOLLHUP);
        if (ready_mask) ep_ready_push_locked(ep, widx, ready_mask);
        spin_unlock_irqrestore(&g_epoll_lock, fl);
        return 0;
    }

    if (op == EPOLL_CTL_MOD) {
        if (existing < 0) {
            spin_unlock_irqrestore(&g_epoll_lock, fl);
            return -2;
        }
        epoll_watch_t *w = ep_watch_at(ep, existing);
        w->events = ev.events;
        w->data = ev.data;
        w->armed = true;
        u32 ready_mask = (u32)init_poll & (ev.events | EPOLLERR | EPOLLHUP);
        if (ready_mask) ep_ready_push_locked(ep, existing, ready_mask);
        spin_unlock_irqrestore(&g_epoll_lock, fl);
        return 0;
    }

    if (op == EPOLL_CTL_DEL) {
        if (existing < 0) {
            spin_unlock_irqrestore(&g_epoll_lock, fl);
            return -2;
        }
        epoll_watch_t *w = ep_watch_at(ep, existing);
        ep_ready_remove_locked(ep, existing);
        ep_direct_del_locked(ep, existing);

        int tfd = w->file ? socket_file_tcp_fd(w->file) : -1;
        if (tfd >= 0 && (u32)tfd < EPOLL_MAX_WATCHES) {
            u32 tc = (u32)tfd >> EPOLL_CHUNK_SHIFT;
            u32 to = (u32)tfd & (EPOLL_CHUNK_SIZE - 1u);
            if (g_tcp_ep_chunks[tc] &&
                g_tcp_ep_chunks[tc][to].ep_idx == (i32)ep->id &&
                g_tcp_ep_chunks[tc][to].watch_idx == existing) {
                g_tcp_ep_chunks[tc][to].ep_idx = -1;
                g_tcp_ep_chunks[tc][to].watch_idx = -1;
            }
        }

        u32 b = ep_fd_hash(fd);
        i32 cur = ep->fd_buckets[b];
        i32 prev = -1;
        while (cur >= 0) {
            if (cur == existing) {
                if (prev < 0) ep->fd_buckets[b] = w->hash_next;
                else {
                    epoll_watch_t *pw = ep_watch_at(ep, prev);
                    if (pw) pw->hash_next = w->hash_next;
                }
                break;
            }
            prev = cur;
            epoll_watch_t *cw = ep_watch_at(ep, cur);
            cur = cw ? cw->hash_next : -1;
        }

        w->active = false;
        w->file = NULL;
        w->free_next = ep->free_head;
        ep->free_head = existing;
        if (ep->watch_count > 0) ep->watch_count--;
        spin_unlock_irqrestore(&g_epoll_lock, fl);
        return 0;
    }

    spin_unlock_irqrestore(&g_epoll_lock, fl);
    return -22;
}

int sys_epoll_wait(int epfd, epoll_event_t *events_u, int maxevents, int timeout_ms) {
    if (!events_u || maxevents <= 0) return -22;
    if (maxevents > 512) maxevents = 512;

    file_t *epf = fd_get(epfd);
    if (!epf || epf->fops != &g_epoll_fops || !epf->private_data) return -9;
    epoll_instance_t *ep = (epoll_instance_t *)epf->private_data;

    u64 deadline_ns = 0;
    if (timeout_ms > 0) {
        deadline_ns = clock_monotonic_ns() + (u64)timeout_ms * 1000000ULL;
    }

    epoll_event_t kout[256];
    int cap = maxevents > 256 ? 256 : maxevents;

    for (;;) {
        net_poll();

        /* Check small direct non-TCP watches (e.g. wake pipes) in O(direct_count) */
        if (ep->direct_count > 0) {
            i32 dw[EPOLL_MAX_POLL_DIRECT];
            int d_fd[EPOLL_MAX_POLL_DIRECT];
            u32 d_ev[EPOLL_MAX_POLL_DIRECT];
            u32 dc = 0;
            u64 fl = spin_lock_irqsave(&g_epoll_lock);
            dc = ep->direct_count;
            for (u32 i = 0; i < dc; i++) {
                i32 wi = ep->direct_watches[i];
                epoll_watch_t *w = ep_watch_at(ep, wi);
                dw[i] = wi;
                d_fd[i] = w ? w->fd : -1;
                d_ev[i] = w ? w->events : 0;
            }
            spin_unlock_irqrestore(&g_epoll_lock, fl);

            for (u32 i = 0; i < dc; i++) {
                if (d_fd[i] < 0) continue;
                file_t *tf = fd_get(d_fd[i]);
                if (!tf || !tf->fops || !tf->fops->poll) continue;
                int pr = tf->fops->poll(tf);
                if (pr > 0) {
                    u32 mask = ((u32)pr == 1u) ? (d_ev[i] & (EPOLLIN | EPOLLOUT)) : ((u32)pr & (d_ev[i] | EPOLLERR | EPOLLHUP));
                    if (mask) {
                        fl = spin_lock_irqsave(&g_epoll_lock);
                        ep_ready_push_locked(ep, dw[i], mask);
                        spin_unlock_irqrestore(&g_epoll_lock, fl);
                    }
                }
            }
        }

        /* Drain O(1) ready queue */
        int n = 0;
        i32 requeue_w[256];
        int requeue_fd[256];
        int requeue_cnt = 0;

        u64 fl = spin_lock_irqsave(&g_epoll_lock);
        while (n < cap && ep->ready_head >= 0) {
            i32 widx = ep->ready_head;
            epoll_watch_t *w = ep_watch_at(ep, widx);
            ep_ready_remove_locked(ep, widx);
            if (!w || !w->active) continue;

            u32 rev = w->pending_revents & (w->events | EPOLLERR | EPOLLHUP);
            w->pending_revents = 0;
            if (!rev) continue;

            kout[n].events = rev;
            kout[n].data = w->data;
            n++;

            if (w->events & EPOLLONESHOT) {
                w->armed = false;
            } else if (!(w->events & EPOLLET)) {
                /* Level-triggered: verify/re-arm next pass */
                requeue_w[requeue_cnt] = widx;
                requeue_fd[requeue_cnt] = w->fd;
                requeue_cnt++;
            }
        }
        spin_unlock_irqrestore(&g_epoll_lock, fl);

        /* Re-arm level-triggered watches that remain ready */
        for (int i = 0; i < requeue_cnt; i++) {
            file_t *tf = fd_get(requeue_fd[i]);
            if (tf && tf->fops && tf->fops->poll) {
                int pr = tf->fops->poll(tf);
                if (pr > 0) {
                    fl = spin_lock_irqsave(&g_epoll_lock);
                    epoll_watch_t *w = ep_watch_at(ep, requeue_w[i]);
                    if (w && w->active) {
                        u32 mask = ((u32)pr == 1u) ? (w->events & (EPOLLIN | EPOLLOUT)) : ((u32)pr & (w->events | EPOLLERR | EPOLLHUP));
                        if (mask) ep_ready_push_locked(ep, requeue_w[i], mask);
                    }
                    spin_unlock_irqrestore(&g_epoll_lock, fl);
                }
            }
        }

        if (n > 0) {
            usize out_bytes = 0;
            if (poll_mul_ok((usize)n, sizeof(epoll_event_t), &out_bytes) != 0) return -22;
            if (poll_copy_to_user(events_u, kout, out_bytes) != 0) {
                return -14;
            }
            return n;
        }
        if (timeout_ms == 0) return 0;
        if (timeout_ms > 0 && clock_monotonic_ns() >= deadline_ns) return 0;

        task_sleep_ms(1);
    }
}
