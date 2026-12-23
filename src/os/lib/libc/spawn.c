/* ============================================================================
 * YamKernel — POSIX compatibility surface (User-Space libc, Phase 6)
 *   - PTY: posix_openpt / grantpt / unlockpt / ptsname(_r) / termios
 *   - inotify: init/init1/add_watch/rm_watch
 *   - pidfd: open/send_signal/getpid + posix_spawn/posix_spawnp
 * ============================================================================ */
#include "unistd.h"
#include "string.h"
#include "stdlib.h"
#include "errno.h"
#include "signal.h"
#include "termios.h"
#include "sys/ioctl.h"
#include "sys/inotify.h"
#include "sys/pidfd.h"
#include "spawn.h"

/* POSIX return convention: -1 with errno on failure. */
static int posix_ret(long rc) {
    if (rc < 0) {
        long e = -rc;
        if (e <= 0 || e >= 4096) e = EIO;
        errno = (int)e;
        return -1;
    }
    return (int)rc;
}

/* ---- PTY ---- */

int posix_openpt(int flags) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_OPEN_MASTER,
                             (u64)(unsigned int)flags, 0, 0);
    return posix_ret(rc);
}

int grantpt(int fd) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_GRANT, (u64)(i64)fd, 0, 0);
    return posix_ret(rc);
}

int unlockpt(int fd) {
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_UNLOCK, (u64)(i64)fd, 0, 0);
    return posix_ret(rc);
}

int ptsname_r(int fd, char *buf, size_t buflen) {
    if (!buf || buflen == 0) {
        errno = EINVAL;
        return -1;
    }
    long rc = (long)syscall4(SYS_PTY_CTL, YAM_PTY_PTSNAME,
                             (u64)(i64)fd, (u64)(usize)buf, (u64)buflen);
    return posix_ret(rc);
}

char *ptsname(int fd) {
    static char g_ptsname_buf[64];
    if (ptsname_r(fd, g_ptsname_buf, sizeof(g_ptsname_buf)) != 0) return NULL;
    return g_ptsname_buf;
}

int tcgetattr(int fd, struct termios *termios_p) {
    if (!termios_p) { errno = EINVAL; return -1; }
    return ioctl(fd, YAM_TCGETS, termios_p) < 0 ? -1 : 0;
}

int tcsetattr(int fd, int optional_actions, const struct termios *termios_p) {
    if (!termios_p) { errno = EINVAL; return -1; }
    unsigned long req = YAM_TCSETS;
    if (optional_actions == TCSADRAIN) req = YAM_TCSETSW;
    else if (optional_actions == TCSAFLUSH) req = YAM_TCSETSF;
    return ioctl(fd, req, (void *)termios_p) < 0 ? -1 : 0;
}

int tcgetpgrp(int fd) {
    int pgid = 0;
    if (ioctl(fd, YAM_TIOCGPGRP, &pgid) < 0) return -1;
    return pgid;
}

int tcsetpgrp(int fd, int pgrp) {
    int p = pgrp;
    if (ioctl(fd, YAM_TIOCSPGRP, &p) < 0) return -1;
    return 0;
}

void cfmakeraw(struct termios *t) {
    if (!t) return;
    t->c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    t->c_oflag &= ~OPOST;
    t->c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t->c_cflag &= ~(CSIZE | PARENB);
    t->c_cflag |= CS8;
    t->c_cc[VMIN] = 1;
    t->c_cc[VTIME] = 0;
}

speed_t cfgetispeed(const struct termios *t) { return t ? t->c_ispeed : 0; }
speed_t cfgetospeed(const struct termios *t) { return t ? t->c_ospeed : 0; }
int cfsetispeed(struct termios *t, speed_t s) { if (t) t->c_ispeed = s; return 0; }
int cfsetospeed(struct termios *t, speed_t s) { if (t) t->c_ospeed = s; return 0; }

/* ---- inotify ---- */

int inotify_init(void) { return inotify_init1(0); }

int inotify_init1(int flags) {
    long rc = (long)syscall4(SYS_INOTIFY_CTL, YAM_INOTIFY_CTL_INIT,
                             (u64)(u32)flags, 0, 0);
    return posix_ret(rc);
}

int inotify_add_watch(int fd, const char *pathname, unsigned int mask) {
    if (!pathname) { errno = EINVAL; return -1; }
    long rc = (long)syscall4(SYS_INOTIFY_CTL, YAM_INOTIFY_CTL_ADD_WATCH,
                             (u64)(i64)fd, (u64)(usize)pathname, (u64)mask);
    return posix_ret(rc);
}

int inotify_rm_watch(int fd, int wd) {
    long rc = (long)syscall4(SYS_INOTIFY_CTL, YAM_INOTIFY_CTL_RM_WATCH,
                             (u64)(i64)fd, (u64)(i64)wd, 0);
    return posix_ret(rc);
}

/* ---- pidfd ---- */

int pidfd_open(int pid, unsigned int flags) {
    long rc = (long)syscall4(SYS_PIDFD_CTL, YAM_PIDFD_CTL_OPEN,
                             (u64)(i64)pid, (u64)flags, 0);
    return posix_ret(rc);
}

int pidfd_send_signal(int pidfd, int sig, void *info, unsigned int flags) {
    (void)info;
    long rc = (long)syscall4(SYS_PIDFD_CTL, YAM_PIDFD_CTL_SEND_SIGNAL,
                             (u64)(i64)pidfd, (u64)(i64)sig, (u64)flags);
    return posix_ret(rc);
}

int pidfd_getpid(int pidfd) {
    long rc = (long)syscall4(SYS_PIDFD_CTL, YAM_PIDFD_CTL_GETPID,
                             (u64)(i64)pidfd, 0, 0);
    return posix_ret(rc);
}

/* ---- posix_spawn ---- */

int posix_spawn_file_actions_init(posix_spawn_file_actions_t *fa) {
    if (!fa) return EINVAL;
    memset(fa, 0, sizeof(*fa));
    fa->used = 1;
    return 0;
}

int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *fa) {
    if (!fa) return EINVAL;
    memset(fa, 0, sizeof(*fa));
    return 0;
}

static yam_spawn_action_t *spawn_new_action(posix_spawn_file_actions_t *fa, int *err) {
    if (!fa || fa->count < 0 || fa->count >= YAM_SPAWN_MAX_ACTIONS) {
        if (err) *err = EAGAIN;
        return NULL;
    }
    yam_spawn_action_t *a = &fa->acts[fa->count];
    memset(a, 0, sizeof(*a));
    fa->used = 1;
    if (err) *err = 0;
    return a;
}

int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *fa,
                                     int fildes, int newfildes) {
    if (fildes < 0 || newfildes < 0) return EBADF;
    int err = 0;
    yam_spawn_action_t *a = spawn_new_action(fa, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_DUP2;
    a->fd = fildes;
    a->newfd = newfildes;
    fa->count++;
    return 0;
}

int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *fa,
                                     int fildes, const char *path, int oflag,
                                     unsigned int mode) {
    if (fildes < 0) return EBADF;
    if (!path) return EINVAL;
    if (strlen(path) >= sizeof(((yam_spawn_action_t *)0)->path)) return ENAMETOOLONG;
    int err = 0;
    yam_spawn_action_t *a = spawn_new_action(fa, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_OPEN;
    a->fd = fildes;
    a->flags = oflag;
    a->mode = (int)mode;
    strncpy(a->path, path, sizeof(a->path) - 1);
    fa->count++;
    return 0;
}

int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *fa, int fildes) {
    if (fildes < 0) return EBADF;
    int err = 0;
    yam_spawn_action_t *a = spawn_new_action(fa, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_CLOSE;
    a->fd = fildes;
    fa->count++;
    return 0;
}

static int spawn_add_chdir(posix_spawn_file_actions_t *fa, const char *path) {
    if (!path) return EINVAL;
    if (strlen(path) >= sizeof(((yam_spawn_action_t *)0)->path)) return ENAMETOOLONG;
    int err = 0;
    yam_spawn_action_t *a = spawn_new_action(fa, &err);
    if (!a) return err;
    a->type = YAM_SPAWN_ACTION_CHDIR;
    strncpy(a->path, path, sizeof(a->path) - 1);
    fa->count++;
    return 0;
}

int posix_spawn_file_actions_addchdir(posix_spawn_file_actions_t *fa, const char *path) {
    return spawn_add_chdir(fa, path);
}

int posix_spawn_file_actions_addchdir_np(posix_spawn_file_actions_t *fa, const char *path) {
    return spawn_add_chdir(fa, path);
}

int posix_spawnattr_init(posix_spawnattr_t *attr) {
    if (!attr) return EINVAL;
    memset(attr, 0, sizeof(*attr));
    attr->used = 1;
    return 0;
}

int posix_spawnattr_destroy(posix_spawnattr_t *attr) {
    if (!attr) return EINVAL;
    memset(attr, 0, sizeof(*attr));
    return 0;
}

int posix_spawnattr_setflags(posix_spawnattr_t *attr, short flags) {
    if (!attr) return EINVAL;
    attr->flags = flags;
    return 0;
}

int posix_spawnattr_setpgroup(posix_spawnattr_t *attr, int pgroup) {
    if (!attr) return EINVAL;
    attr->pgroup = pgroup;
    return 0;
}

int posix_spawnattr_setsigdefault(posix_spawnattr_t *attr, const unsigned long *sigdefault) {
    if (!attr || !sigdefault) return EINVAL;
    attr->sigdefault = *sigdefault;
    return 0;
}

int posix_spawnattr_setsigmask(posix_spawnattr_t *attr, const unsigned long *sigmask) {
    if (!attr || !sigmask) return EINVAL;
    attr->sigmask = *sigmask;
    return 0;
}

static int spawn_apply_attr(const posix_spawnattr_t *attr) {
    if (!attr || !attr->used) return 0;
    if (attr->flags & POSIX_SPAWN_SETSID) {
        if (setsid() < 0) return errno ? errno : EPERM;
    }
    if (attr->flags & POSIX_SPAWN_SETPGROUP) {
        if (setpgid(0, attr->pgroup) < 0) return errno ? errno : EPERM;
    }
    if (attr->flags & POSIX_SPAWN_SETSIGDEF) {
        for (int s = 1; s < 32; s++) {
            if (attr->sigdefault & (1UL << (unsigned)s)) {
                struct sigaction sa;
                memset(&sa, 0, sizeof(sa));
                sa.sa_handler = SIG_DFL;
                sigaction(s, &sa, NULL);
            }
        }
    }
    if (attr->flags & POSIX_SPAWN_SETSIGMASK) {
        sigset_t set = (sigset_t)attr->sigmask;
        sigprocmask(SIG_SETMASK, &set, NULL);
    }
    return 0;
}

static int spawn_apply_actions(const posix_spawn_file_actions_t *fa) {
    if (!fa) return 0;
    int n = fa->count;
    if (n > YAM_SPAWN_MAX_ACTIONS) n = YAM_SPAWN_MAX_ACTIONS;
    for (int i = 0; i < n; i++) {
        const yam_spawn_action_t *a = &fa->acts[i];
        if (a->type == YAM_SPAWN_ACTION_DUP2) {
            int r = dup2(a->fd, a->newfd);
            if (r < 0) return r == -1 ? (errno ? errno : EBADF) : (int)(-r);
        } else if (a->type == YAM_SPAWN_ACTION_OPEN) {
            int fd = open(a->path, a->flags, (mode_t)a->mode);
            if (fd < 0) return fd == -1 ? (errno ? errno : ENOENT) : (int)(-fd);
            if (fd != a->fd) {
                int r = dup2(fd, a->fd);
                if (r < 0) {
                    int e = r == -1 ? (errno ? errno : EIO) : (int)(-r);
                    close(fd);
                    return e;
                }
                close(fd);
            }
        } else if (a->type == YAM_SPAWN_ACTION_CLOSE) {
            close(a->fd);
        } else if (a->type == YAM_SPAWN_ACTION_CHDIR) {
            int r = chdir(a->path);
            if (r < 0) return r == -1 ? (errno ? errno : ENOENT) : (int)(-r);
        }
    }
    return 0;
}

static void spawn_exec_child(const char *path,
                            const posix_spawn_file_actions_t *fa,
                            const posix_spawnattr_t *attr,
                            char *const argv[], char *const envp[]) {
    int e = spawn_apply_attr(attr);
    if (e == 0) e = spawn_apply_actions(fa);
    if (e == 0) {
        execve(path, argv, envp);
        e = errno ? errno : ENOEXEC;
    }
    _exit(e > 0 && e < 256 ? e : 127);
}

static int spawn_search_path(const char *file, char *out, usize out_cap) {
    if (!file || !file[0]) return ENOENT;
    for (const char *p = file; *p; p++) {
        if (*p == '/') {
            if (strlen(file) >= out_cap) return ENAMETOOLONG;
            strncpy(out, file, out_cap - 1);
            out[out_cap - 1] = 0;
            return 0;
        }
    }
    const char *path = getenv("PATH");
    if (!path || !path[0]) path = "/bin:/usr/bin:/sbin:/usr/sbin";
    const char *seg = path;
    while (*seg) {
        const char *end = seg;
        while (*end && *end != ':') end++;
        usize dlen = (usize)(end - seg);
        if (dlen > 0 && dlen + 1 + strlen(file) < out_cap) {
            usize k = 0;
            for (usize i = 0; i < dlen; i++) out[k++] = seg[i];
            out[k++] = '/';
            const char *f = file;
            while (*f) out[k++] = *f++;
            out[k] = 0;
            int fd = open(out, O_RDONLY);
            if (fd >= 0) {
                close(fd);
                return 0;
            }
        }
        if (!*end) break;
        seg = end + 1;
    }
    return ENOENT;
}

int posix_spawn(int *pid, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]) {
    if (!pid || !path || !path[0]) return EINVAL;
    long cpid = (long)syscall0(SYS_FORK);
    if (cpid < 0) {
        long e = -cpid;
        return (e > 0 && e < 4096) ? (int)e : EAGAIN;
    }
    if (cpid == 0) {
        spawn_exec_child(path, file_actions, attrp, argv, envp);
    }
    *pid = (int)cpid;
    return 0;
}

int posix_spawnp(int *pid, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]) {
    char resolved[256];
    int e = spawn_search_path(file, resolved, sizeof(resolved));
    if (e != 0) return e;
    return posix_spawn(pid, resolved, file_actions, attrp, argv, envp);
}

int pidfd_spawn(int *pidfd, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]) {
    int pid = 0;
    int rc = posix_spawn(&pid, path, file_actions, attrp, argv, envp);
    if (rc != 0) return rc;
    int pfd = pidfd_open(pid, 0);
    if (pfd < 0) return errno ? errno : EIO;
    if (pidfd) *pidfd = pfd;
    return 0;
}

int pidfd_spawnp(int *pidfd, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]) {
    int pid = 0;
    int rc = posix_spawnp(&pid, file, file_actions, attrp, argv, envp);
    if (rc != 0) return rc;
    int pfd = pidfd_open(pid, 0);
    if (pfd < 0) return errno ? errno : EIO;
    if (pidfd) *pidfd = pfd;
    return 0;
}
