#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#include "../libyam/syscall.h"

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

int *__errno_location(void);
void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void free(void *ptr);
void *memset(void *dst, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
size_t strlen(const char *s);
char *strncpy(char *dst, const char *src, size_t n);
int64_t read(int fd, void *buf, size_t count);
int64_t write(int fd, const void *buf, size_t count);
int64_t readv(int fd, const void *iov, int iovcnt);
int64_t writev(int fd, const void *iov, int iovcnt);
void __yam_pal_thread_init(void);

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
int setpgid(int pid, int pgid) { (void)pid; (void)pgid; return 0; }
int setsid(void) { return getpid(); }
int fork(void) {
    int rc = (int)syscall0(SYS_FORK);
    if (rc < 0) *__errno_location() = PAL_ENOMEM;
    return rc;
}
int waitpid(int pid, int *status, int options) {
    int rc = (int)syscall3(SYS_WAITPID, (uint64_t)(int64_t)pid, (uint64_t)(uintptr_t)status, (uint64_t)(uint32_t)options);
    if (rc < 0) *__errno_location() = PAL_EINVAL;
    return rc;
}
int waitid(int idtype, int id, void *infop, int options) {
    (void)idtype; (void)id; (void)infop; (void)options;
    *__errno_location() = PAL_ENOSYS;
    return -1;
}
int execvp(const char *file, char *const argv[]) {
    int rc = (int)syscall3(SYS_EXECVE, (uint64_t)(uintptr_t)file, (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)environ);
    *__errno_location() = PAL_ENOENT;
    return rc;
}
int kill(int pid, int sig) {
    int rc = (int)syscall2(SYS_KILL, (uint64_t)(int64_t)pid, (uint64_t)(uint32_t)sig);
    if (rc < 0) *__errno_location() = PAL_EINVAL;
    return rc;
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

/* ---- Real Kernel epoll + sendfile (Phase 7) ---- */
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
int inotify_init1(int flags) { (void)flags; *__errno_location() = PAL_ENOSYS; return -1; }
int inotify_add_watch(int fd, const char *pathname, uint32_t mask) { (void)fd; (void)pathname; (void)mask; *__errno_location() = PAL_ENOSYS; return -1; }
int dl_iterate_phdr(int (*cb)(void *, size_t, void *), void *data) { (void)cb; (void)data; return 0; }
void *dlopen(const char *filename, int flags) { (void)filename; (void)flags; *__errno_location() = PAL_ENOSYS; return NULL; }
void *dlsym(void *handle, const char *symbol) { (void)handle; (void)symbol; return NULL; }
int dlclose(void *handle) { (void)handle; return 0; }
int pidfd_getpid(int fd) { (void)fd; *__errno_location() = PAL_ENOSYS; return -1; }
int pidfd_spawnp(int *pidfd, const char *file, const void *fa, const void *attr, char *const argv[], char *const envp[]) { (void)pidfd; (void)file; (void)fa; (void)attr; (void)argv; (void)envp; *__errno_location() = PAL_ENOSYS; return PAL_ENOSYS; }
int posix_spawnp(int *pid, const char *file, const void *fa, const void *attr, char *const argv[], char *const envp[]) { (void)pid; (void)file; (void)fa; (void)attr; (void)argv; (void)envp; return PAL_ENOSYS; }
int posix_spawn_file_actions_init(void *fa) { (void)fa; return 0; }
int posix_spawn_file_actions_destroy(void *fa) { (void)fa; return 0; }
int posix_spawn_file_actions_adddup2(void *fa, int fildes, int newfildes) { (void)fa; (void)fildes; (void)newfildes; return 0; }
int posix_spawn_file_actions_addchdir(void *fa, const char *path) { (void)fa; (void)path; return PAL_ENOSYS; }
int posix_spawn_file_actions_addchdir_np(void *fa, const char *path) { (void)fa; (void)path; return PAL_ENOSYS; }
int posix_spawnattr_init(void *attr) { (void)attr; return 0; }
int posix_spawnattr_destroy(void *attr) { (void)attr; return 0; }
int posix_spawnattr_setflags(void *attr, short flags) { (void)attr; (void)flags; return 0; }
int posix_spawnattr_setpgroup(void *attr, int pgroup) { (void)attr; (void)pgroup; return 0; }
int posix_spawnattr_setsigdefault(void *attr, const void *sigdefault) { (void)attr; (void)sigdefault; return 0; }
int posix_openpt(int flags) { (void)flags; *__errno_location() = PAL_ENOSYS; return -1; }
int grantpt(int fd) { (void)fd; return -1; }
int unlockpt(int fd) { (void)fd; return -1; }
int ptsname(int fd, char *buf, size_t buflen) { (void)fd; (void)buf; (void)buflen; return -1; }
int tcgetattr(int fd, void *t) { (void)fd; (void)t; *__errno_location() = PAL_ENOTTY; return -1; }
int tcsetattr(int fd, int a, const void *t) { (void)fd; (void)a; (void)t; *__errno_location() = PAL_ENOTTY; return -1; }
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
