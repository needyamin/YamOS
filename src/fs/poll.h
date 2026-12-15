/* ============================================================================
 * YamKernel — Poll & O(1) Epoll Subsystem (Phase 7)
 * ============================================================================ */
#ifndef _FS_POLL_H
#define _FS_POLL_H

#include <nexus/types.h>

struct file;

/* Events for poll / epoll */
#define POLLIN      0x001u
#define POLLOUT     0x004u
#define POLLERR     0x008u
#define POLLHUP     0x010u
#define POLLNVAL    0x020u

#define EPOLLIN       0x001u
#define EPOLLPRI      0x002u
#define EPOLLOUT      0x004u
#define EPOLLERR      0x008u
#define EPOLLHUP      0x010u
#define EPOLLRDHUP    0x2000u
#define EPOLLONESHOT  (1u << 30)
#define EPOLLET       (1u << 31)

#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3
#define EPOLL_CLOEXEC 0x80000

typedef struct {
    int   fd;
    u16   events;     /* Requested events */
    u16   revents;    /* Returned events */
} pollfd_t;

typedef struct PACKED {
    u32 events;
    u64 data;
} epoll_event_t;

int sys_poll(pollfd_t *fds, u32 nfds, i64 timeout_ms);

/* O(1) epoll syscalls */
int sys_epoll_create1(int flags);
int sys_epoll_ctl(int epfd, int op, int fd, const epoll_event_t *event_u);
int sys_epoll_wait(int epfd, epoll_event_t *events_u, int maxevents, int timeout_ms);

/* Kernel readiness edge notification hooks */
void epoll_init(void);
void epoll_notify_file(struct file *f, u32 revents);
void epoll_notify_tcp(int tcp_fd, u32 revents);
void epoll_register_tcp_file(int tcp_fd, struct file *f);
void epoll_unregister_tcp_file(int tcp_fd);

#endif /* _FS_POLL_H */
