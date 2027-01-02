#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "../libyam/syscall.h"
#include "../libyam/posix.h"
#include "../yamgit/yam_zlib.h"

#define PAL_EPERM        1
#define PAL_ENOENT       2
#define PAL_EINTR        4
#define PAL_EIO          5
#define PAL_EAGAIN       11
#define PAL_ENOMEM       12
#define PAL_EINVAL       22
#define PAL_ENOTTY       25
#define PAL_ENOSYS       38
#define PAL_EOPNOTSUPP   95
#define PAL_ECONNRESET   104
#define PAL_ETIMEDOUT    110
#define PAL_ECONNREFUSED 111
#define PAL_ESRCH        3
#define PAL_ENOEXEC      8
#define PAL_EBADF        9
#define PAL_EACCES       13
#define PAL_EFAULT       14
#define PAL_EEXIST       17
#define PAL_ENOTDIR      20
#define PAL_EISDIR       21
#define PAL_ENFILE       23
#define PAL_EMFILE       24
#define PAL_ENOSPC       28
#define PAL_EPIPE        32
#define PAL_ERANGE       34
#define PAL_ENAMETOOLONG 36
#define PAL_ENOTEMPTY    39


int *__errno_location(void);
void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
char *strncpy(char *dst, const char *src, size_t n);
int strcmp(const char *a, const char *b);
char *getenv(const char *name);
int open(const char *path, int oflag, ...);
int close(int fd);
int dup2(int oldfd, int newfd);
int chdir(const char *path);
int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int64_t readv(int fd, const void *iov, int iovcnt);
int64_t writev(int fd, const void *iov, int iovcnt);
void __yam_pal_thread_init(void);

int *__errno_location(void);

static int pal_posix_ret(long rc) {
    if (rc < 0) {
        long e = -rc;
        if (e <= 0 || e >= 4096) e = PAL_EIO;
        *__errno_location() = (int)e;
        return -1;
    }
    return (int)rc;
}

extern void (*__init_array_start[])(void);
extern void (*__init_array_end[])(void);

void *__dso_handle = (void *)&__dso_handle;

static char *g_default_env[] = {
    "PATH=/bin:/usr/bin",
    "HOME=/",
    "OS=YamOS",
    NULL
};
char **environ = g_default_env;

void __yam_pal_init(uint64_t argc, char **argv, char **envp) {
    if (envp && envp[0]) environ = envp;
    __yam_pal_thread_init();
    for (void (**fn)(void) = __init_array_start; fn < __init_array_end; fn++) {
        if (*fn) ((void (*)(int, char **, char **))*fn)((int)argc, argv, envp);
    }
}

/* ---- Process lifecycle & identity ---- */
__attribute__((noreturn)) void _exit(int status) {
    syscall1(SYS_EXIT_GROUP, (uint64_t)(int64_t)status);
    syscall1(SYS_EXIT, (uint64_t)(int64_t)status);
    for (;;) syscall0(SYS_YIELD);
}

__attribute__((noreturn)) void exit(int status) {
    _exit(status);
}

__attribute__((noreturn)) void abort(void) {
    static const char msg[] = "aborted\n";
    syscall3(SYS_WRITE, 2, (uint64_t)(uintptr_t)msg, sizeof(msg) - 1);
    _exit(134);
}

int getpid(void) { return (int)syscall0(SYS_GETPID); }
int getppid(void) { return (int)syscall0(SYS_GETPPID); }
uint32_t getuid(void) { return (uint32_t)syscall0(SYS_GETUID); }
uint32_t geteuid(void) { return (uint32_t)syscall0(SYS_GETUID); }
int setuid(uint32_t uid) {
    int rc = (int)syscall2(SYS_SETUID, (uint64_t)uid, (uint64_t)-1);
    if (rc < 0) { *__errno_location() = PAL_EPERM; return -1; }
    return 0;
}
int setgid(uint32_t gid) { (void)gid; return 0; }
int setgroups(size_t size, const uint32_t *list) { (void)size; (void)list; return 0; }
int setpgid(int pid, int pgid) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_SETPGID, (uint64_t)(int64_t)pid, (uint64_t)(int64_t)pgid);
    if (rc < 0) { *__errno_location() = (int)(-rc); return -1; }
    return 0;
}
int getpgrp(void) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_GETPGRP, 0, 0);
    if (rc < 0) return pal_posix_ret(rc);
    return (int)rc;
}
int getpgid(int pid) { (void)pid; return getpgrp(); }
int setsid(void) {
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_SETSID, 0, 0);
    if (rc < 0) { pal_posix_ret(rc); return -1; }
    return (int)rc;
}
int getsid(int pid) {
    (void)pid;
    long rc = (long)syscall3(SYS_JOB_CTL, YAM_JOB_GETSID, 0, 0);
    if (rc < 0) return pal_posix_ret(rc);
    return (int)rc;
}
int fork(void) {
    int rc = (int)syscall0(SYS_FORK);
    if (rc < 0) { *__errno_location() = PAL_ENOMEM; return -1; }
    return rc;
}
int waitpid(int pid, int *status, int options) {
    int rc = (int)syscall3(SYS_WAITPID, (uint64_t)(int64_t)pid, (uint64_t)(uintptr_t)status, (uint64_t)(uint32_t)options);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return rc;
}
int waitid(int idtype, int id, void *infop, int options) {
    long rc = (long)syscall4(SYS_WAITID, (uint64_t)(int64_t)idtype,
                             (uint64_t)(uint64_t)(uint32_t)id,
                             (uint64_t)(uintptr_t)infop, (uint64_t)(uint32_t)options);
    if (rc < 0) {
        int e = (int)(-rc);
        if (e <= 0 || e > 133) e = PAL_EINVAL;
        *__errno_location() = e;
        return -1;
    }
    return 0;
}
int execvp(const char *file, char *const argv[]) {
    if (!file || !file[0]) { *__errno_location() = PAL_ENOENT; return -1; }
    bool has_slash = false;
    for (const char *p = file; *p; p++) {
        if (*p == '/') { has_slash = true; break; }
    }
    if (has_slash) {
        syscall3(SYS_EXECVE, (uint64_t)(uintptr_t)file, (uint64_t)(uintptr_t)argv,
                 (uint64_t)(uintptr_t)environ);
        *__errno_location() = PAL_ENOENT;
        return -1;
    }
    const char *path = getenv("PATH");
    if (!path || !path[0]) path = "/bin:/usr/bin:/sbin:/usr/sbin";
    const char *seg = path;
    char cand[256];
    while (*seg) {
        const char *end = seg;
        while (*end && *end != ':') end++;
        size_t dlen = (size_t)(end - seg);
        size_t flen = strlen(file);
        if (dlen > 0 && dlen + 1 + flen < sizeof(cand)) {
            size_t k = 0;
            for (size_t i = 0; i < dlen; i++) cand[k++] = seg[i];
            cand[k++] = '/';
            for (size_t i = 0; i < flen; i++) cand[k++] = file[i];
            cand[k] = 0;
            syscall3(SYS_EXECVE, (uint64_t)(uintptr_t)cand, (uint64_t)(uintptr_t)argv,
                     (uint64_t)(uintptr_t)environ);
        }
        if (!*end) break;
        seg = end + 1;
    }
    *__errno_location() = PAL_ENOENT;
    return -1;
}
int kill(int pid, int sig) {
    int rc = (int)syscall2(SYS_KILL, (uint64_t)(int64_t)pid, (uint64_t)(uint32_t)sig);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int killpg(int pgrp, int sig) { return kill(-pgrp, sig); }
int pause(void) { syscall1(SYS_SLEEPMS, 50); *__errno_location() = PAL_EINTR; return -1; }

/* ---- Signals ---- */
int sigemptyset(void *set) { if (set) memset(set, 0, 128); return 0; }
int sigaddset(void *set, int signum) {
    if (!set || signum < 1 || signum > 64) return -1;
    uint64_t *w = (uint64_t *)set;
    w[0] |= (1ULL << (signum - 1));
    return 0;
}
int sigaction(int signum, const void *act, void *oldact) {
    (void)signum; (void)act; (void)oldact;
    return 0;
}
int sigaltstack(const void *ss, void *old_ss) {
    (void)ss; (void)old_ss;
    return 0;
}
void (*signal(int signum, void (*handler)(int)))(int) {
    (void)signum;
    return handler;
}

/* ---- Clocks ---- */
struct pal_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

int clock_gettime(int clk_id, struct pal_timespec *tp) {
    if (!tp) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    /* Linux CLOCK_REALTIME=0, CLOCK_MONOTONIC=1; YamOS has CLOCK_MONOTONIC=1, CLOCK_REALTIME=0 */
    int yam_clk = (clk_id == 0) ? 0 /* REALTIME */ : 1 /* MONOTONIC */;
    yam_timespec_t yts;
    if ((int64_t)syscall2(SYS_CLOCK_GETTIME, (uint64_t)yam_clk, (uint64_t)(uintptr_t)&yts) < 0) {
        *__errno_location() = PAL_EINVAL;
        return -1;
    }
    tp->tv_sec = yts.tv_sec;
    tp->tv_nsec = yts.tv_nsec;
    return 0;
}

int clock_nanosleep(int clockid, int flags, const struct pal_timespec *request, struct pal_timespec *remain) {
    (void)clockid; (void)flags;
    if (!request) return PAL_EINVAL;
    int64_t ms = request->tv_sec * 1000LL + (request->tv_nsec + 999999LL) / 1000000LL;
    if (ms > 0) syscall1(SYS_SLEEPMS, (uint64_t)ms);
    if (remain) { remain->tv_sec = 0; remain->tv_nsec = 0; }
    return 0;
}

/* ---- Environment & Host ---- */
static size_t env_match_len(const char *entry, const char *name) {
    size_t i = 0;
    while (name[i] && entry[i] && entry[i] == name[i]) i++;
    if (!name[i] && entry[i] == '=') return i;
    return 0;
}

char *getenv(const char *name) {
    if (!name || !environ) return NULL;
    for (size_t i = 0; environ[i]; i++) {
        size_t n = env_match_len(environ[i], name);
        if (n > 0) return environ[i] + n + 1;
    }
    return NULL;
}

static char **g_owned_env = NULL;
static size_t g_owned_cap = 0;

static void ensure_owned_env(void) {
    if (g_owned_env && environ == g_owned_env) return;
    size_t cnt = 0;
    while (environ && environ[cnt]) cnt++;
    g_owned_cap = cnt + 16;
    g_owned_env = (char **)calloc(g_owned_cap, sizeof(char *));
    if (!g_owned_env) return;
    for (size_t i = 0; i < cnt; i++) g_owned_env[i] = environ[i];
    environ = g_owned_env;
}

int setenv(const char *name, const char *value, int overwrite) {
    if (!name || !*name || !value) return -1;
    ensure_owned_env();
    if (!g_owned_env) return -1;
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);
    size_t cnt = 0;
    while (g_owned_env[cnt]) {
        if (env_match_len(g_owned_env[cnt], name) > 0) {
            if (!overwrite) return 0;
            char *kv = (char *)malloc(nlen + 1 + vlen + 1);
            if (!kv) return -1;
            memcpy(kv, name, nlen);
            kv[nlen] = '=';
            memcpy(kv + nlen + 1, value, vlen + 1);
            g_owned_env[cnt] = kv;
            return 0;
        }
        cnt++;
    }
    if (cnt + 1 >= g_owned_cap) {
        size_t nc = g_owned_cap * 2;
        char **ne = (char **)calloc(nc, sizeof(char *));
        if (!ne) return -1;
        for (size_t i = 0; i < cnt; i++) ne[i] = g_owned_env[i];
        g_owned_env = ne;
        g_owned_cap = nc;
        environ = g_owned_env;
    }
    char *kv = (char *)malloc(nlen + 1 + vlen + 1);
    if (!kv) return -1;
    memcpy(kv, name, nlen);
    kv[nlen] = '=';
    memcpy(kv + nlen + 1, value, vlen + 1);
    g_owned_env[cnt] = kv;
    g_owned_env[cnt + 1] = NULL;
    return 0;
}

int unsetenv(const char *name) {
    if (!name || !environ) return -1;
    ensure_owned_env();
    size_t dst = 0;
    for (size_t i = 0; environ[i]; i++) {
        if (env_match_len(environ[i], name) == 0) {
            environ[dst++] = environ[i];
        }
    }
    environ[dst] = NULL;
    return 0;
}

int gethostname(char *name, size_t len) {
    if (!name || len == 0) return -1;
    strncpy(name, "yamos", len - 1);
    name[len - 1] = '\0';
    return 0;
}

int getpwuid_r(uint32_t uid, void *pwd, char *buf, size_t buflen, void **result) {
    (void)uid; (void)pwd; (void)buf; (void)buflen;
    if (result) *result = NULL;
    return PAL_ENOENT;
}

unsigned long getauxval(unsigned long type) {
    (void)type;
    return 0;
}

long sysconf(int name) {
    switch (name) {
    case 30 /* _SC_PAGESIZE */: return 4096;
    case 84 /* _SC_NPROCESSORS_ONLN */: {
        yam_sched_info_t sinfo;
        if (syscall1(SYS_SCHED_INFO, (uint64_t)(uintptr_t)&sinfo) == 0 && sinfo.detected_cpus > 0) {
            return (long)sinfo.detected_cpus;
        }
        return 1;
    }
    case 2 /* _SC_CLK_TCK */: return 100;
    default: return -1;
    }
}

const char *gnu_get_libc_version(void) { return "2.39"; }

int __xpg_strerror_r(int errnum, char *buf, size_t buflen) {
    if (!buf || buflen == 0) return PAL_EINVAL;
    const char *msg = "yamos error";
    switch (errnum) {
    case PAL_EPERM: msg = "Operation not permitted"; break;
    case PAL_ENOENT: msg = "No such file or directory"; break;
    case PAL_EIO: msg = "Input/output error"; break;
    case PAL_EAGAIN: msg = "Resource temporarily unavailable"; break;
    case PAL_ENOMEM: msg = "Cannot allocate memory"; break;
    case PAL_EINVAL: msg = "Invalid argument"; break;
    case PAL_ENOSYS: msg = "Function not implemented"; break;
    case PAL_ETIMEDOUT: msg = "Connection timed out"; break;
    case PAL_ECONNREFUSED: msg = "Connection refused"; break;
    default: break;
    }
    strncpy(buf, msg, buflen - 1);
    buf[buflen - 1] = '\0';
    return 0;
}

/* ---- Sockets (YamOS TCP/UDP Syscalls) ---- */
int socket(int domain, int type, int protocol) {
    int rc = (int)syscall3(SYS_SOCKET, (uint64_t)domain, (uint64_t)type, (uint64_t)protocol);
    if (rc < 0) {
        *__errno_location() = (rc == -1) ? PAL_EINVAL : -rc;
        return -1;
    }
    return rc;
}
int bind(int sockfd, const void *addr, uint32_t addrlen) {
    int rc = (int)syscall3(SYS_BIND, (uint64_t)sockfd, (uint64_t)(uintptr_t)addr, addrlen);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int connect(int sockfd, const void *addr, uint32_t addrlen) {
    int rc = (int)syscall3(SYS_CONNECT, (uint64_t)sockfd, (uint64_t)(uintptr_t)addr, addrlen);
    if (rc < 0) {
        *__errno_location() = (rc == -115) ? 115 /* EINPROGRESS */ : PAL_ECONNREFUSED;
        return -1;
    }
    return 0;
}
int listen(int sockfd, int backlog) {
    int rc = (int)syscall2(SYS_LISTEN, (uint64_t)sockfd, (uint64_t)backlog);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int accept(int sockfd, void *addr, uint32_t *addrlen) {
    int rc = (int)syscall4(SYS_ACCEPT4, (uint64_t)sockfd, (uint64_t)(uintptr_t)addr, (uint64_t)(uintptr_t)addrlen, 0);
    if (rc < 0) { *__errno_location() = (rc == -PAL_EAGAIN) ? PAL_EAGAIN : PAL_EINVAL; return -1; }
    return rc;
}
int accept4(int sockfd, void *addr, uint32_t *addrlen, int flags) {
    int rc = (int)syscall4(SYS_ACCEPT4, (uint64_t)sockfd, (uint64_t)(uintptr_t)addr, (uint64_t)(uintptr_t)addrlen, (uint64_t)flags);
    if (rc < 0) { *__errno_location() = (rc == -PAL_EAGAIN) ? PAL_EAGAIN : PAL_EINVAL; return -1; }
    return rc;
}
int64_t send(int sockfd, const void *buf, size_t len, int flags) {
    (void)flags;
    int64_t rc = write(sockfd, buf, len);
    return rc;
}
int64_t recv(int sockfd, void *buf, size_t len, int flags) {
    (void)flags;
    int64_t rc = read(sockfd, buf, len);
    return rc;
}
int64_t sendto(int sockfd, const void *buf, size_t len, int flags, const void *dest, uint32_t alen) {
    int64_t rc = (int64_t)syscall6(SYS_SENDTO, (uint64_t)sockfd, (uint64_t)(uintptr_t)buf, (uint64_t)len,
                                   (uint64_t)flags, (uint64_t)(uintptr_t)dest, (uint64_t)alen);
    if (rc < 0) { *__errno_location() = (int)-rc; return -1; }
    return rc;
}
int64_t recvfrom(int sockfd, void *buf, size_t len, int flags, void *src, uint32_t *alen) {
    int64_t rc = (int64_t)syscall6(SYS_RECVFROM, (uint64_t)sockfd, (uint64_t)(uintptr_t)buf, (uint64_t)len,
                                   (uint64_t)flags, (uint64_t)(uintptr_t)src, (uint64_t)(uintptr_t)alen);
    if (rc < 0) { *__errno_location() = (int)-rc; return -1; }
    return rc;
}
struct pal_msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    const void *msg_iov;
    size_t msg_iovlen;
    void *msg_control;
    size_t msg_controllen;
    int msg_flags;
};
int64_t sendmsg(int sockfd, const struct pal_msghdr *msg, int flags) {
    if (!msg) { *__errno_location() = PAL_EINVAL; return -1; }
    int64_t rc = (int64_t)syscall3(SYS_SENDMSG, (uint64_t)sockfd, (uint64_t)(uintptr_t)msg, (uint64_t)flags);
    if (rc < 0) { *__errno_location() = (int)(-rc); return -1; }
    return rc;
}
int64_t recvmsg(int sockfd, struct pal_msghdr *msg, int flags) {
    if (!msg) { *__errno_location() = PAL_EINVAL; return -1; }
    int64_t rc = (int64_t)syscall3(SYS_RECVMSG, (uint64_t)sockfd, (uint64_t)(uintptr_t)msg, (uint64_t)flags);
    if (rc < 0) { *__errno_location() = (int)(-rc); return -1; }
    return rc;
}
int shutdown(int sockfd, int how) {
    int rc = (int)syscall2(SYS_SHUTDOWN, (uint64_t)sockfd, (uint64_t)how);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int getsockname(int sockfd, void *addr, uint32_t *alen) {
    int rc = (int)syscall3(SYS_GETSOCKNAME, (uint64_t)sockfd, (uint64_t)(uintptr_t)addr, (uint64_t)(uintptr_t)alen);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int getpeername(int sockfd, void *addr, uint32_t *alen) {
    int rc = (int)syscall3(SYS_GETPEERNAME, (uint64_t)sockfd, (uint64_t)(uintptr_t)addr, (uint64_t)(uintptr_t)alen);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int getsockopt(int sockfd, int lvl, int opt, void *val, uint32_t *len) {
    int rc = (int)syscall5(SYS_GETSOCKOPT, (uint64_t)sockfd, (uint64_t)lvl, (uint64_t)opt,
                           (uint64_t)(uintptr_t)val, (uint64_t)(uintptr_t)len);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int setsockopt(int sockfd, int lvl, int opt, const void *val, uint32_t len) {
    int rc = (int)syscall5(SYS_SETSOCKOPT, (uint64_t)sockfd, (uint64_t)lvl, (uint64_t)opt,
                           (uint64_t)(uintptr_t)val, (uint64_t)len);
    if (rc < 0) { *__errno_location() = PAL_EINVAL; return -1; }
    return 0;
}
int socketpair(int domain, int type, int protocol, int sv[2]) {
    if (!sv) { *__errno_location() = PAL_EINVAL; return -1; }
    int rc = (int)syscall4(SYS_SOCKETPAIR, (uint64_t)domain, (uint64_t)type,
                           (uint64_t)protocol, (uint64_t)(uintptr_t)sv);
    if (rc < 0) { *__errno_location() = -rc; return -1; }
    return 0;
}
int getaddrinfo(const char *node, const char *service, const void *hints, void **res) {
    (void)node; (void)service; (void)hints; if (res) *res = NULL; return -2;
}
void freeaddrinfo(void *res) { (void)res; }
const char *gai_strerror(int errcode) { (void)errcode; return "DNS lookup unavailable"; }
int __res_init(void) { return 0; }

/* ---- Real Kernel epoll + sendfile ---- */
int epoll_create1(int flags) {
    int rc = (int)syscall1(SYS_EPOLL_CREATE1, (uint64_t)flags);
    if (rc < 0) { *__errno_location() = -rc; return -1; }
    return rc;
}
int epoll_ctl(int epfd, int op, int fd, void *event) {
    int rc = (int)syscall4(SYS_EPOLL_CTL, (uint64_t)epfd, (uint64_t)op, (uint64_t)fd, (uint64_t)(uintptr_t)event);
    if (rc < 0) { *__errno_location() = -rc; return -1; }
    return 0;
}
int epoll_wait(int epfd, void *events, int maxevents, int timeout) {
    int rc = (int)syscall4(SYS_EPOLL_WAIT, (uint64_t)epfd, (uint64_t)(uintptr_t)events,
                           (uint64_t)maxevents, (uint64_t)(int64_t)timeout);
    if (rc < 0) { *__errno_location() = -rc; return -1; }
    return rc;
}
int64_t sendfile(int out_fd, int in_fd, int64_t *offset, size_t count) {
    int64_t rc = (int64_t)syscall4(SYS_SENDFILE, (uint64_t)out_fd, (uint64_t)in_fd,
                                   (uint64_t)(uintptr_t)offset, (uint64_t)count);
    if (rc < 0) { *__errno_location() = (int)-rc; return -1; }
    return rc;
}
int inotify_init1(int flags);
int inotify_init(void) { return inotify_init1(0); }
int inotify_init1(int flags) {
    long rc = (long)syscall4(SYS_INOTIFY_CTL, YAM_INOTIFY_CTL_INIT,
                             (uint64_t)(uint32_t)flags, 0, 0);
    return pal_posix_ret(rc);
}
int inotify_add_watch(int fd, const char *pathname, uint32_t mask) {
    if (!pathname) { *__errno_location() = PAL_EINVAL; return -1; }
    long rc = (long)syscall4(SYS_INOTIFY_CTL, YAM_INOTIFY_CTL_ADD_WATCH,
                             (uint64_t)(int64_t)fd, (uint64_t)(uintptr_t)pathname,
                             (uint64_t)mask);
    return pal_posix_ret(rc);
}
int inotify_rm_watch(int fd, int wd) {
    long rc = (long)syscall4(SYS_INOTIFY_CTL, YAM_INOTIFY_CTL_RM_WATCH,
                             (uint64_t)(int64_t)fd, (uint64_t)(int64_t)wd, 0);
    return pal_posix_ret(rc);
}
int dl_iterate_phdr(int (*cb)(void *, size_t, void *), void *data) { (void)cb; (void)data; return 0; }
void *dlopen(const char *filename, int flags) { (void)filename; (void)flags; *__errno_location() = PAL_ENOSYS; return NULL; }
void *dlsym(void *handle, const char *symbol) { (void)handle; (void)symbol; *__errno_location() = PAL_ENOSYS; return NULL; }
int dlclose(void *handle) { (void)handle; *__errno_location() = PAL_ENOSYS; return -1; }

/* ---- pidfd ---- */
int pidfd_open(int pid, unsigned int flags) {
    long rc = (long)syscall4(SYS_PIDFD_CTL, YAM_PIDFD_CTL_OPEN,
                             (uint64_t)(int64_t)pid, (uint64_t)flags, 0);
    return pal_posix_ret(rc);
}
int pidfd_send_signal(int fd, int sig, void *info, unsigned int flags) {
    (void)info;
    long rc = (long)syscall4(SYS_PIDFD_CTL, YAM_PIDFD_CTL_SEND_SIGNAL,
                             (uint64_t)(int64_t)fd, (uint64_t)(int64_t)sig,
                             (uint64_t)flags);
    return pal_posix_ret(rc);
}
int pidfd_getpid(int fd) {
    long rc = (long)syscall4(SYS_PIDFD_CTL, YAM_PIDFD_CTL_GETPID,
                             (uint64_t)(int64_t)fd, 0, 0);
    return pal_posix_ret(rc);
}

/* ---- posix_spawn ---- */
int posix_spawn_file_actions_init(posix_spawn_file_actions_t *fa) {
    if (!fa) return PAL_EINVAL;
    memset(fa, 0, sizeof(*fa));
    fa->used = 1;
    return 0;
}
int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *fa) {
    if (!fa) return PAL_EINVAL;
    memset(fa, 0, sizeof(*fa));
    return 0;
}
static yam_spawn_action_t *pal_new_action(posix_spawn_file_actions_t *fa, int *err) {
    if (!fa || fa->count < 0 || fa->count >= YAM_SPAWN_MAX_ACTIONS) {
        if (err) *err = PAL_EAGAIN;
        return NULL;
    }
    yam_spawn_action_t *a = &fa->acts[fa->count];
    memset(a, 0, sizeof(*a));
    fa->used = 1;
    if (err) *err = 0;
    return a;
}
int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *fa_v, int fildes, int newfildes) {
    if (fildes < 0 || newfildes < 0) return PAL_EBADF;
    int err = 0;
    yam_spawn_action_t *a = pal_new_action((posix_spawn_file_actions_t *)fa_v, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_DUP2;
    a->fd = fildes;
    a->newfd = newfildes;
    ((posix_spawn_file_actions_t *)fa_v)->count++;
    return 0;
}
int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *fa_v, int fildes, const char *path, int oflag, unsigned int mode) {
    posix_spawn_file_actions_t *fa = fa_v;
    if (fildes < 0) return PAL_EBADF;
    if (!path) return PAL_EINVAL;
    if (strlen(path) >= sizeof(((yam_spawn_action_t *)0)->path)) return PAL_ENAMETOOLONG;
    int err = 0;
    yam_spawn_action_t *a = pal_new_action(fa, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_OPEN;
    a->fd = fildes;
    a->flags = oflag;
    a->mode = (int)mode;
    strncpy(a->path, path, sizeof(a->path) - 1);
    fa->count++;
    return 0;
}
int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *fa_v, int fildes) {
    if (fildes < 0) return PAL_EBADF;
    int err = 0;
    yam_spawn_action_t *a = pal_new_action((posix_spawn_file_actions_t *)fa_v, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_CLOSE;
    a->fd = fildes;
    ((posix_spawn_file_actions_t *)fa_v)->count++;
    return 0;
}
static int pal_add_chdir(posix_spawn_file_actions_t *fa, const char *path) {
    if (!path) return PAL_EINVAL;
    if (strlen(path) >= sizeof(((yam_spawn_action_t *)0)->path)) return PAL_ENAMETOOLONG;
    int err = 0;
    yam_spawn_action_t *a = pal_new_action(fa, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_CHDIR;
    strncpy(a->path, path, sizeof(a->path) - 1);
    fa->count++;
    return 0;
}
int posix_spawn_file_actions_addchdir(posix_spawn_file_actions_t *fa_v, const char *path) {
    return pal_add_chdir((posix_spawn_file_actions_t *)fa_v, path);
}
int posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t *fa_v, const char *path) {
    return pal_add_chdir((posix_spawn_file_actions_t *)fa_v, path);
}
int posix_spawnattr_init(posix_spawnattr_t *attr) {
    if (!attr) return PAL_EINVAL;
    memset(attr, 0, sizeof(*attr));
    attr->used = 1;
    return 0;
}
int posix_spawnattr_destroy(posix_spawnattr_t *attr) {
    if (!attr) return PAL_EINVAL;
    memset(attr, 0, sizeof(*attr));
    return 0;
}
int posix_spawnattr_setflags(posix_spawnattr_t *attr, short flags) {
    if (!attr) return PAL_EINVAL;
    attr->flags = flags;
    return 0;
}
int posix_spawnattr_setpgroup(posix_spawnattr_t *attr, int pgroup) {
    if (!attr) return PAL_EINVAL;
    attr->pgroup = pgroup;
    return 0;
}
int posix_spawnattr_setsigdefault(posix_spawnattr_t *attr, const unsigned long *sigdefault) {
    if (!attr || !sigdefault) return PAL_EINVAL;
    attr->sigdefault = *sigdefault;
    return 0;
}
int posix_spawnattr_setsigmask(posix_spawnattr_t *attr, const unsigned long *sigmask) {
    if (!attr || !sigmask) return PAL_EINVAL;
    attr->sigmask = *sigmask;
    return 0;
}
static int pal_spawn_apply_attr(const posix_spawnattr_t *attr) {
    if (!attr || !attr->used) return 0;
    if (attr->flags & POSIX_SPAWN_SETSID) {
        if (setsid() < 0) return *__errno_location() ? *__errno_location() : PAL_EPERM;
    }
    if (attr->flags & POSIX_SPAWN_SETPGROUP) {
        if (setpgid(0, attr->pgroup) < 0) return *__errno_location() ? *__errno_location() : PAL_EPERM;
    }
    return 0;
}
static int pal_spawn_apply_actions(const posix_spawn_file_actions_t *fa) {
    if (!fa) return 0;
    int n = fa->count;
    if (n > YAM_SPAWN_MAX_ACTIONS) n = YAM_SPAWN_MAX_ACTIONS;
    for (int i = 0; i < n; i++) {
        const yam_spawn_action_t *a = &fa->acts[i];
        if (a->type == YAM_SPAWN_ACTION_DUP2) {
            if (dup2(a->fd, a->newfd) < 0) return *__errno_location() ? *__errno_location() : PAL_EBADF;
        } else if (a->type == YAM_SPAWN_ACTION_OPEN) {
            int fd = open(a->path, a->flags, (unsigned int)a->mode);
            if (fd < 0) return *__errno_location() ? *__errno_location() : PAL_ENOENT;
            if (fd != a->fd) {
                if (dup2(fd, a->fd) < 0) {
                    int e = *__errno_location() ? *__errno_location() : PAL_EIO;
                    close(fd);
                    return e;
                }
                close(fd);
            }
        } else if (a->type == YAM_SPAWN_ACTION_CLOSE) {
            close(a->fd);
        } else if (a->type == YAM_SPAWN_ACTION_CHDIR) {
            if (chdir(a->path) < 0) return *__errno_location() ? *__errno_location() : PAL_ENOENT;
        }
    }
    return 0;
}
static int pal_spawn_search_path(const char *file, char *out, size_t cap) {
    if (!file || !file[0]) return PAL_ENOENT;
    for (const char *p = file; *p; p++) {
        if (*p == '/') {
            if (strlen(file) >= cap) return PAL_ENAMETOOLONG;
            strncpy(out, file, cap - 1);
            out[cap - 1] = 0;
            return 0;
        }
    }
    const char *path = getenv("PATH");
    if (!path || !path[0]) path = "/bin:/usr/bin:/sbin:/usr/sbin";
    const char *seg = path;
    while (*seg) {
        const char *end = seg;
        while (*end && *end != ':') end++;
        size_t dlen = (size_t)(end - seg);
        if (dlen > 0 && dlen + 1 + strlen(file) < cap) {
            size_t k = 0;
            for (size_t i = 0; i < dlen; i++) out[k++] = seg[i];
            out[k++] = '/';
            for (const char *f = file; *f; f++) out[k++] = *f;
            out[k] = 0;
            int fd = open(out, 0);
            if (fd >= 0) {
                close(fd);
                return 0;
            }
        }
        if (!*end) break;
        seg = end + 1;
    }
    return PAL_ENOENT;
}
static int pal_spawn_common(int *pid, const char *path, const void *fa_v,
                            const void *attr_v, char *const argv[],
                            char *const envp[]) {
    if (!pid || !path || !path[0]) return PAL_EINVAL;
    int rc = fork();
    if (rc < 0) return *__errno_location() ? *__errno_location() : PAL_EAGAIN;
    if (rc == 0) {
        int e = pal_spawn_apply_attr((const posix_spawnattr_t *)attr_v);
        if (e == 0) e = pal_spawn_apply_actions((const posix_spawn_file_actions_t *)fa_v);
        if (e == 0) {
            syscall3(SYS_EXECVE, (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)argv,
                     (uint64_t)(uintptr_t)(envp ? envp : environ));
            e = *__errno_location() ? *__errno_location() : PAL_ENOEXEC;
        }
        _exit(e > 0 && e < 256 ? e : 127);
    }
    *pid = rc;
    return 0;
}
int posix_spawn(int *pid, const char *path, const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    return pal_spawn_common(pid, path, fa, attr, argv, envp);
}
int posix_spawnp(int *pid, const char *file, const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    char resolved[256];
    int e = pal_spawn_search_path(file, resolved, sizeof(resolved));
    if (e != 0) return e;
    return pal_spawn_common(pid, resolved, fa, attr, argv, envp);
}
int pidfd_spawn(int *pidfd, const char *path, const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    int pid = 0;
    int rc = posix_spawn(&pid, path, fa, attr, argv, envp);
    if (rc != 0) return rc;
    int pfd = pidfd_open(pid, 0);
    if (pfd < 0) return *__errno_location() ? *__errno_location() : PAL_EIO;
    if (pidfd) *pidfd = pfd;
    return 0;
}
int pidfd_spawnp(int *pidfd, const char *file, const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
    int pid = 0;
    int rc = posix_spawnp(&pid, file, fa, attr, argv, envp);
    if (rc != 0) return rc;
    int pfd = pidfd_open(pid, 0);
    if (pfd < 0) return *__errno_location() ? *__errno_location() : PAL_EIO;
    if (pidfd) *pidfd = pfd;
    return 0;
}

/* ---- PTY / termios ---- */
int posix_openpt(int flags) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_OPEN_MASTER,
                             (uint64_t)(uint32_t)flags, 0, 0);
    return pal_posix_ret(rc);
}
int grantpt(int fd) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_GRANT, (uint64_t)(int64_t)fd, 0, 0);
    return pal_posix_ret(rc);
}
int unlockpt(int fd) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_UNLOCK, (uint64_t)(int64_t)fd, 0, 0);
    return pal_posix_ret(rc);
}
int ptsname_r(int fd, char *buf, size_t buflen) {
    if (!buf || buflen == 0) { *__errno_location() = PAL_EINVAL; return -1; }
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_PTSNAME,
                             (uint64_t)(int64_t)fd, (uint64_t)(uintptr_t)buf,
                             (uint64_t)buflen);
    return pal_posix_ret(rc);
}
char *ptsname(int fd) {
    static char g_pts_name[64];
    if (ptsname_r(fd, g_pts_name, sizeof(g_pts_name)) != 0) return NULL;
    return g_pts_name;
}
int tcgetattr(int fd, void *t) {
    if (!t) { *__errno_location() = PAL_EINVAL; return -1; }
    long rc = (long)syscall3(SYS_IOCTL, (uint64_t)(int64_t)fd, YAM_TCGETS,
                             (uint64_t)(uintptr_t)t);
    return pal_posix_ret(rc);
}
int tcsetattr(int fd, int a, const void *t) {
    if (!t) { *__errno_location() = PAL_EINVAL; return -1; }
    uint64_t req = YAM_TCSETS;
    if (a == 1) req = YAM_TCSETSW;
    else if (a == 2) req = YAM_TCSETSF;
    long rc = (long)syscall3(SYS_IOCTL, (uint64_t)(int64_t)fd, req,
                             (uint64_t)(uintptr_t)t);
    return pal_posix_ret(rc);
}
int tcgetpgrp(int fd) {
    int pg = 0;
    long rc = (long)syscall3(SYS_IOCTL, (uint64_t)(int64_t)fd, YAM_TIOCGPGRP,
                             (uint64_t)(uintptr_t)&pg);
    if (rc < 0) return pal_posix_ret(rc);
    return pg;
}
int tcsetpgrp(int fd, int pgrp) {
    int p = pgrp;
    long rc = (long)syscall3(SYS_IOCTL, (uint64_t)(int64_t)fd, YAM_TIOCSPGRP,
                             (uint64_t)(uintptr_t)&p);
    return pal_posix_ret(rc);
}
void cfmakeraw(void *t_v) {
    yam_termios_t *t = (yam_termios_t *)t_v;
    if (!t) return;
    t->c_iflag &= ~(YAM_IGNBRK | YAM_BRKINT | YAM_PARMRK | YAM_ISTRIP |
                    YAM_INLCR | YAM_IGNCR | YAM_ICRNL | YAM_IXON);
    t->c_oflag &= ~YAM_OPOST;
    t->c_lflag &= ~(YAM_ECHO | YAM_ECHONL | YAM_ICANON | YAM_ISIG | YAM_IEXTEN);
    t->c_cflag &= ~(YAM_CSIZE | YAM_PARENB);
    t->c_cflag |= YAM_CS8;
    t->c_cc[YAM_VMIN] = 1;
    t->c_cc[YAM_VTIME] = 0;
}
/* ---- Binary fd I/O & PAL buffer handles (no hex encode/decode on hot paths) ----
 * Buffers carry a fixed header before the user area: {uint64 cap; uint64 len;}
 * len tracks filled bytes so reads append and writes size transfers directly.
 * Raw bytes never pass through UTF-8 strings or hex on the data path. */

typedef struct {
    uint64_t cap;
    uint64_t len;
} yam_buf_hdr_t;

#define YAM_BUF_HDR_SZ ((size_t)sizeof(yam_buf_hdr_t))
#define YAM_BUF_MAX    (64LL * 1024 * 1024)

static yam_buf_hdr_t *yam_buf_hdr_of(void *p) {
    if (!p) return (yam_buf_hdr_t *)0;
    return (yam_buf_hdr_t *)((uint8_t *)p - YAM_BUF_HDR_SZ);
}

void *yam_pal_buf_alloc(int64_t nbytes) {
    if (nbytes <= 0 || nbytes > YAM_BUF_MAX) return (void *)0;
    uint8_t *raw = (uint8_t *)malloc((size_t)nbytes + YAM_BUF_HDR_SZ);
    if (!raw) return (void *)0;
    yam_buf_hdr_t *h = (yam_buf_hdr_t *)raw;
    h->cap = (uint64_t)nbytes;
    h->len = 0;
    return (void *)(raw + YAM_BUF_HDR_SZ);
}

int64_t yam_pal_buf_free(void *p) {
    if (!p) return -PAL_EINVAL;
    free((uint8_t *)p - YAM_BUF_HDR_SZ);
    return 0;
}

int64_t yam_pal_buf_size(void *p) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    return h ? (int64_t)h->len : -1;
}

int64_t yam_pal_buf_set_size(void *p, int64_t len) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || len < 0 || (uint64_t)len > h->cap) return -PAL_EINVAL;
    h->len = (uint64_t)len;
    return len;
}

/* Drop the first off bytes (memmove the remainder to the front). Used to
 * resume partial writes without keeping explicit offsets in the caller. */
int64_t yam_pal_buf_shift(void *p, int64_t off) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || off < 0) return -PAL_EINVAL;
    if ((uint64_t)off > h->len) return -PAL_EINVAL;
    if (off > 0) {
        memmove((uint8_t *)p, (const uint8_t *)p + off, (size_t)(h->len - (uint64_t)off));
        h->len -= (uint64_t)off;
    }
    return (int64_t)h->len;
}

/* Find the HTTP header terminator "\r\n\r\n" starting at off; returns the
 * index of the '\r' that begins it, or -1 when not present. Scans raw bytes
 * so header detection works regardless of body content. */
int64_t yam_pal_buf_find_crlfcrlf(void *p, int64_t off) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || off < 0 || (uint64_t)off > h->len) return -1;
    const uint8_t *b = (const uint8_t *)p;
    for (uint64_t i = (uint64_t)off; i + 4 <= h->len; i++) {
        if (b[i] == 13 && b[i + 1] == 10 && b[i + 2] == 13 && b[i + 3] == 10) return (int64_t)i;
    }
    return -1;
}

int64_t yam_pal_buf_byte(void *p, int64_t idx) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || idx < 0 || (uint64_t)idx >= h->len) return -1;
    return (int64_t)((uint8_t *)p)[idx];
}

/* Copy [off, off+nbytes) out as a NUL-terminated string. Text paths only:
 * embedded NULs truncate, matching the legacy fd_read_str semantics. */
const char *yam_pal_buf_read_str(void *p, int64_t off, int64_t nbytes) {
    static char *g_bin_str_buf = (char *)0;
    static size_t g_bin_str_cap = 0;
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || off < 0 || nbytes < 0) return "";
    if ((uint64_t)off > h->len) return "";
    if ((uint64_t)(off + nbytes) > h->len) nbytes = (int64_t)(h->len - (uint64_t)off);
    if ((size_t)nbytes + 1u > g_bin_str_cap) {
        size_t want = ((size_t)nbytes + 256u + 63u) & ~(size_t)63u;
        char *nb = (char *)malloc(want);
        if (!nb) return "";
        free(g_bin_str_buf);
        g_bin_str_buf = nb;
        g_bin_str_cap = want;
    }
    if (nbytes > 0) memcpy(g_bin_str_buf, (const uint8_t *)p + off, (size_t)nbytes);
    g_bin_str_buf[nbytes] = '\0';
    return g_bin_str_buf;
}

/* Hex-encode [off, off+nbytes) — utility helper for diagnostic/control paths. */
const char *yam_pal_buf_read_hex(void *p, int64_t off, int64_t nbytes) {
    static char *g_bin_hex_buf = (char *)0;
    static size_t g_bin_hex_cap = 0;
    static const char HEXD[] = "0123456789abcdef";
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || off < 0 || nbytes < 0) return "";
    if ((uint64_t)off > h->len) return "";
    if ((uint64_t)(off + nbytes) > h->len) nbytes = (int64_t)(h->len - (uint64_t)off);
    if ((size_t)nbytes * 2u + 1u > g_bin_hex_cap) {
        size_t want = ((size_t)nbytes * 2u + 256u + 63u) & ~(size_t)63u;
        char *nb = (char *)malloc(want);
        if (!nb) return "";
        free(g_bin_hex_buf);
        g_bin_hex_buf = nb;
        g_bin_hex_cap = want;
    }
    const uint8_t *src = (const uint8_t *)p + off;
    for (int64_t i = 0; i < nbytes; i++) {
        g_bin_hex_buf[(size_t)i * 2u] = HEXD[src[i] >> 4];
        g_bin_hex_buf[(size_t)i * 2u + 1u] = HEXD[src[i] & 0xFu];
    }
    g_bin_hex_buf[(size_t)nbytes * 2u] = '\0';
    return g_bin_hex_buf;
}

/* Raw SYS_READ appended at the buffer's current len (no encoding). Returns
 * bytes read (>0), 0 = clean EOF, -11 = EAGAIN (no data yet), or -errno. */
int64_t yam_pal_fd_read_bin(int64_t fd, void *p, int64_t max_bytes) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || max_bytes <= 0) return -PAL_EINVAL;
    if ((uint64_t)max_bytes > h->cap - h->len) max_bytes = (int64_t)(h->cap - h->len);
    if (max_bytes <= 0) return -PAL_ENOSPC;
    int64_t n = (int64_t)syscall3(SYS_READ, (uint64_t)fd,
                                  (uint64_t)(uintptr_t)((uint8_t *)p + h->len),
                                  (uint64_t)max_bytes);
    if (n > 0) h->len += (uint64_t)n;
    return n;
}

/* Raw bulk write of buffer range [off, off+len) with EAGAIN retry, mirroring
 * p9_write_all. Returns bytes written or the negative errno. */
int64_t yam_pal_fd_write_bin(int64_t fd, void *p, int64_t off, int64_t len) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || off < 0 || len < 0) return -PAL_EINVAL;
    if ((uint64_t)(off + len) > h->len) return -PAL_EINVAL;
    size_t sent = 0;
    int retries = 0;
    const uint8_t *base = (const uint8_t *)p + off;
    while ((int64_t)sent < len) {
        int64_t w = (int64_t)syscall3(SYS_WRITE_FD, (uint64_t)fd,
                                      (uint64_t)(uintptr_t)(base + sent),
                                      (uint64_t)(len - (int64_t)sent));
        if (w > 0) {
            sent += (size_t)w;
            retries = 0;
            continue;
        }
        if ((w == -11 || w == -115) && retries < 400) {
            retries++;
            extern int64_t yam_pal_sleep_ms(int64_t ms);
            (void)yam_pal_sleep_ms(1);
            continue;
        }
        return sent > 0 ? (int64_t)sent : w;
    }
    return (int64_t)sent;
}

/* Single non-blocking write attempt of buffer range [off, off+len) — no retry.
 * Returns bytes written (may be partial), -11 = EAGAIN, or the negative errno.
 * This is the relay-pump primitive: backpressure is handled by the caller
 * through epoll mask transitions instead of inline sleeping. */
int64_t yam_pal_fd_write_bin_nb(int64_t fd, void *p, int64_t off, int64_t len) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || off < 0 || len < 0) return -PAL_EINVAL;
    if ((uint64_t)(off + len) > h->len) return -PAL_EINVAL;
    if (len == 0) return 0;
    return (int64_t)syscall3(SYS_WRITE_FD, (uint64_t)fd,
                             (uint64_t)(uintptr_t)((const uint8_t *)p + off),
                             (uint64_t)len);
}

int64_t yam_pal_sched_yield(void) {
    (void)syscall3(SYS_YIELD, 0, 0, 0);
    return 0;
}

/* Binary gzip (RFC 1952 stored-deflate, IEEE 802.3 CRC32) returned as a PAL
 * buffer handle; replaces the hex round-trip in yamweb gzip responses. */
static uint32_t yam_bin_crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

void *yam_pal_gzip_buf(void *src_buf, int64_t len) {
    if (!src_buf || len < 0) return (void *)0;
    yam_buf_hdr_t *sh = yam_buf_hdr_of(src_buf);
    if (!sh || (uint64_t)len > sh->len) return (void *)0;
    if (len > 262144LL) len = 262144LL;
    const uint8_t *in = (const uint8_t *)src_buf;
    size_t in_len = (size_t)len;
    uint8_t *comp = (uint8_t *)0;
    size_t comp_len = 0;
    int rc = -1;
    if (in_len > 0) {
        rc = yam_deflate_raw(in, in_len, &comp, &comp_len);
    }
    if (rc == 0 && comp && comp_len + 18u < in_len + 23u) {
        void *p = yam_pal_buf_alloc((int64_t)(comp_len + 32u));
        if (!p) { free(comp); return (void *)0; }
        uint8_t *gz = (uint8_t *)p;
        size_t q = 0;
        gz[q++] = 0x1Fu; gz[q++] = 0x8Bu; gz[q++] = 0x08u; gz[q++] = 0x00u;
        gz[q++] = 0x00u; gz[q++] = 0x00u; gz[q++] = 0x00u; gz[q++] = 0x00u;
        gz[q++] = 0x00u; gz[q++] = 0x03u; /* OS = Unix */
        memcpy(gz + q, comp, comp_len);
        q += comp_len;
        free(comp);
        uint32_t crc = yam_crc32(in, in_len);
        uint32_t isz = (uint32_t)in_len;
        gz[q++] = (uint8_t)(crc & 0xFFu); gz[q++] = (uint8_t)((crc >> 8) & 0xFFu);
        gz[q++] = (uint8_t)((crc >> 16) & 0xFFu); gz[q++] = (uint8_t)((crc >> 24) & 0xFFu);
        gz[q++] = (uint8_t)(isz & 0xFFu); gz[q++] = (uint8_t)((isz >> 8) & 0xFFu);
        gz[q++] = (uint8_t)((isz >> 16) & 0xFFu); gz[q++] = (uint8_t)((isz >> 24) & 0xFFu);
        yam_buf_hdr_t *dh = yam_buf_hdr_of(p);
        dh->len = q;
        return p;
    }
    if (comp) free(comp);
    /* Fallback: RFC 1952 stored-deflate blocks (supports > 65535 bytes cleanly) */
    size_t max_blocks = (in_len / 65535u) + 1u;
    void *p = yam_pal_buf_alloc((int64_t)(in_len + max_blocks * 5u + 32u));
    if (!p) return (void *)0;
    uint8_t *gz = (uint8_t *)p;
    size_t q = 0;
    gz[q++] = 0x1Fu; gz[q++] = 0x8Bu; gz[q++] = 0x08u; gz[q++] = 0x00u;
    gz[q++] = 0x00u; gz[q++] = 0x00u; gz[q++] = 0x00u; gz[q++] = 0x00u;
    gz[q++] = 0x00u; gz[q++] = 0x03u;
    size_t off = 0;
    do {
        size_t chunk = in_len - off;
        if (chunk > 65535u) chunk = 65535u;
        int is_last = (off + chunk >= in_len) ? 1 : 0;
        gz[q++] = (uint8_t)is_last;
        uint16_t ulen = (uint16_t)chunk;
        uint16_t nlen = (uint16_t)(~ulen);
        gz[q++] = (uint8_t)(ulen & 0xFFu);
        gz[q++] = (uint8_t)(ulen >> 8);
        gz[q++] = (uint8_t)(nlen & 0xFFu);
        gz[q++] = (uint8_t)(nlen >> 8);
        if (chunk > 0) { memcpy(gz + q, in + off, chunk); q += chunk; }
        off += chunk;
    } while (off < in_len);
    uint32_t crc = yam_bin_crc32_ieee(in, in_len);
    uint32_t isz = (uint32_t)in_len;
    gz[q++] = (uint8_t)(crc & 0xFFu); gz[q++] = (uint8_t)((crc >> 8) & 0xFFu);
    gz[q++] = (uint8_t)((crc >> 16) & 0xFFu); gz[q++] = (uint8_t)((crc >> 24) & 0xFFu);
    gz[q++] = (uint8_t)(isz & 0xFFu); gz[q++] = (uint8_t)((isz >> 8) & 0xFFu);
    gz[q++] = (uint8_t)((isz >> 16) & 0xFFu); gz[q++] = (uint8_t)((isz >> 24) & 0xFFu);
    yam_buf_hdr_t *dh = yam_buf_hdr_of(p);
    dh->len = q;
    return p;
}

void *yam_pal_gzip_bin(const char *input) {
    if (!input) input = "";
    size_t len = strlen(input);
    if (len > 262144u) len = 262144u;
    void *tmp = yam_pal_buf_alloc((int64_t)(len + 1u));
    if (!tmp) return (void *)0;
    if (len > 0) memcpy(tmp, input, len);
    yam_buf_hdr_of(tmp)->len = len;
    void *out = yam_pal_gzip_buf(tmp, (int64_t)len);
    (void)yam_pal_buf_free(tmp);
    return out;
}

void *yam_pal_deflate_bin(const char *input) {
    if (!input) input = "";
    size_t len = strlen(input);
    if (len > 262144u) len = 262144u;
    uint8_t *zbuf = (uint8_t *)0;
    size_t zlen = 0;
    if (yam_zlib_deflate((const uint8_t *)input, len, &zbuf, &zlen) != 0 || !zbuf || zlen == 0) {
        if (zbuf) free(zbuf);
        return (void *)0;
    }
    void *p = yam_pal_buf_alloc((int64_t)(zlen + 16u));
    if (!p) { free(zbuf); return (void *)0; }
    memcpy(p, zbuf, zlen);
    yam_buf_hdr_of(p)->len = zlen;
    free(zbuf);
    return p;
}

int64_t yam_pal_buf_append_str(void *p, const char *s) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h || !s) return -PAL_EINVAL;
    size_t sl = strlen(s);
    if (h->len + sl > h->cap) return -PAL_ENOSPC;
    if (sl > 0) memcpy((uint8_t *)p + h->len, s, sl);
    h->len += (uint64_t)sl;
    return (int64_t)h->len;
}

int64_t yam_pal_buf_append_u8(void *p, int64_t b) {
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    if (!h) return -PAL_EINVAL;
    if (h->len + 1u > h->cap) return -PAL_ENOSPC;
    ((uint8_t *)p)[h->len++] = (uint8_t)(b & 0xFF);
    return (int64_t)h->len;
}

/* FastCGI responder request builder — byte-identical to the legacy hex-built
 * sequence (BEGIN_REQUEST, PARAMS, empty PARAMS, [STDIN body], empty STDIN). */
static int64_t yam_fcgi_put_record(uint8_t *out, size_t cap, size_t *pos,
                                   uint8_t rtype, const uint8_t *content, size_t clen) {
    if (*pos + 8u + clen > cap) return -1;
    out[(*pos)++] = 0x01u;             /* version */
    out[(*pos)++] = rtype;
    out[(*pos)++] = 0x00u;             /* requestId = 1 */
    out[(*pos)++] = 0x01u;
    out[(*pos)++] = (uint8_t)((clen >> 8) & 0xFFu);
    out[(*pos)++] = (uint8_t)(clen & 0xFFu);
    out[(*pos)++] = 0x00u;             /* padding */
    out[(*pos)++] = 0x00u;             /* reserved */
    for (size_t i = 0; i < clen; i++) out[(*pos)++] = content[i];
    return 0;
}

static size_t yam_fcgi_put_len(uint8_t *out, size_t len) {
    if (len < 128u) {
        out[0] = (uint8_t)len;
        return 1u;
    }
    uint32_t v = (uint32_t)len;
    out[0] = (uint8_t)(((v >> 24) & 0x7Fu) | 0x80u);
    out[1] = (uint8_t)((v >> 16) & 0xFFu);
    out[2] = (uint8_t)((v >> 8) & 0xFFu);
    out[3] = (uint8_t)(v & 0xFFu);
    return 4u;
}

static size_t yam_fcgi_nv(uint8_t *out, const char *name, const char *val) {
    size_t nl = strlen(name), vl = strlen(val);
    size_t k = 0;
    k += yam_fcgi_put_len(out + k, nl);
    k += yam_fcgi_put_len(out + k, vl);
    for (size_t i = 0; i < nl; i++) out[k++] = (uint8_t)name[i];
    for (size_t i = 0; i < vl; i++) out[k++] = (uint8_t)val[i];
    return k;
}

void *yam_pal_fcgi_request(const char *method, const char *path, const char *body) {
    if (!method) method = "GET";
    if (!path) path = "/";
    if (!body) body = "";
    size_t mlen = strlen(method), plen = strlen(path), blen = strlen(body);
    size_t nv_cap = (14u + mlen + 8u) + (11u + plen + 8u) + (11u + plen + 8u) + (15u + 8u + 8u) + 32u;
    uint8_t begin[8];
    begin[0] = 0x00; begin[1] = 0x01; /* role = RESPONDER */
    begin[2] = 0x00;                  /* flags */
    begin[3] = 0x00; begin[4] = 0x00; begin[5] = 0x00; /* reserved */
    begin[6] = 0x00; begin[7] = 0x00;
    size_t total = 8u + 8u                     /* BEGIN_REQUEST */
                 + 8u + nv_cap                 /* PARAMS (name/value content) */
                 + 8u                          /* PARAMS terminator */
                 + (8u + blen)                 /* STDIN body */
                 + 8u                          /* STDIN terminator */
                 + 64u;
    void *p = yam_pal_buf_alloc((int64_t)total);
    if (!p) return (void *)0;
    uint8_t *out = (uint8_t *)p;
    size_t pos = 0;
    (void)yam_fcgi_put_record(out, total, &pos, 0x01, begin, 8u);
    uint8_t *nvbuf = (uint8_t *)malloc(nv_cap ? nv_cap : 1u);
    if (!nvbuf) { (void)yam_pal_buf_free(p); return (void *)0; }
    size_t nvlen = 0;
    nvlen += yam_fcgi_nv(nvbuf + nvlen, "REQUEST_METHOD", method);
    nvlen += yam_fcgi_nv(nvbuf + nvlen, "REQUEST_URI", path);
    nvlen += yam_fcgi_nv(nvbuf + nvlen, "SCRIPT_NAME", path);
    nvlen += yam_fcgi_nv(nvbuf + nvlen, "SERVER_PROTOCOL", "HTTP/1.1");
    (void)yam_fcgi_put_record(out, total, &pos, 0x04, nvbuf, nvlen);
    free(nvbuf);
    (void)yam_fcgi_put_record(out, total, &pos, 0x04, (const uint8_t *)0, 0u);
    if (blen > 0) {
        (void)yam_fcgi_put_record(out, total, &pos, 0x05, (const uint8_t *)body, blen);
    }
    (void)yam_fcgi_put_record(out, total, &pos, 0x05, (const uint8_t *)0, 0u);
    yam_buf_hdr_t *h = yam_buf_hdr_of(p);
    h->len = pos;
    return p;
}

int chroot(const char *path) { (void)path; *__errno_location() = PAL_EPERM; return -1; }

/* ---- Minimal unwind / panic-abort symbols ---- */
__attribute__((weak)) void rust_eh_personality(void) {}
__attribute__((noreturn)) void abort(void);
void _Unwind_Resume(void *exc) { (void)exc; abort(); }
int _Unwind_RaiseException(void *exc) { (void)exc; abort(); return 0; }
void _Unwind_DeleteException(void *exc) { (void)exc; }
int _Unwind_Backtrace(int (*trace)(void *, void *), void *arg) { (void)trace; (void)arg; return 0; }
uintptr_t _Unwind_GetIP(void *ctx) { (void)ctx; return 0; }
uintptr_t _Unwind_GetIPInfo(void *ctx, int *ip_before) { (void)ctx; if (ip_before) *ip_before = 0; return 0; }
uintptr_t _Unwind_GetCFA(void *ctx) { (void)ctx; return 0; }
uintptr_t _Unwind_GetRegionStart(void *ctx) { (void)ctx; return 0; }
uintptr_t _Unwind_GetLanguageSpecificData(void *ctx) { (void)ctx; return 0; }
uintptr_t _Unwind_GetDataRelBase(void *ctx) { (void)ctx; return 0; }
uintptr_t _Unwind_GetTextRelBase(void *ctx) { (void)ctx; return 0; }
void _Unwind_SetGR(void *ctx, int index, uintptr_t val) { (void)ctx; (void)index; (void)val; }
void _Unwind_SetIP(void *ctx, uintptr_t val) { (void)ctx; (void)val; }
void *_Unwind_FindEnclosingFunction(void *pc) { (void)pc; return NULL; }
