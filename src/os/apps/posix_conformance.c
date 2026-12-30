/* ============================================================================
 * YamOS Phase 6 — POSIX & Linux Compatibility Conformance Probe
 *   (dynamic PIE: linked against libc.so + ld-yamos.so)
 *
 * Checks:
 *   1. pty_job_control : /dev/ptmx + /dev/pts/N, termios canonical/raw,
 *                        TIOCGWINSZ/TIOCSWINSZ, Ctrl-C (SIGINT) and
 *                        Ctrl-Z (SIGTSTP) + SIGCONT/SIGKILL via pidfd
 *   2. inotify_epoll   : inotify_init1/add_watch/rm_watch, CREATE/MODIFY/
 *                        CLOSE_WRITE/MOVED_FROM/MOVED_TO/DELETE/IGNORED
 *                        delivered through epoll
 *   3. pidfd_spawn     : posix_spawnp addopen redirection, addchdir_np,
 *                        SETPGROUP attr, pidfd_open/getpid/send_signal
 *   4. dlopen_cycle    : dlopen/dlsym/dlclose/reload of /lib/libyamplug.so
 *   5. system_popen    : system("... > file"), system(NULL), popen/pclose
 *   6. linux_abi       : curated static Linux x86_64 ELF smoke tests
 *   7. leak_check      : /proc/kstats task/pipe counters balanced
 * ============================================================================ */
#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "unistd.h"
#include "fcntl.h"
#include "errno.h"
#include "signal.h"
#include "termios.h"
#include "spawn.h"
#include "dlfcn.h"
#include "sys/ioctl.h"
#include "sys/inotify.h"
#include "sys/pidfd.h"
#include "../libyam/syscall.h"

#define EPOLLIN_U       0x001u
#define EPOLL_CTL_ADD_U 1

typedef struct __attribute__((packed)) {
    u32 events;
    u64 data;
} epoll_ev_t;

static int g_pass = 0;
static int g_total = 0;
static char g_fail[160];

static const char *g_cur = "";
static void check_begin(const char *name) { g_total++; g_cur = name; }
static int check_end(int ok, const char *name) {
    if (ok) {
        g_pass++;
        printf("[POSIX] %s PASS\n", g_cur);
        return 1;
    }
    if (g_fail[0] == 0) {
        strncpy(g_fail, name, sizeof(g_fail) - 1);
        g_fail[sizeof(g_fail) - 1] = 0;
    }
    printf("[POSIX] %s FAIL %s\n", g_cur, name);
    return 0;
}

/* ---- small helpers ---- */

static int file_read_all(const char *path, char *buf, int cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int total = 0;
    while (total < cap - 1) {
        isize n = read(fd, buf + total, (usize)(cap - 1 - total));
        if (n <= 0) break;
        total += (int)n;
    }
    close(fd);
    buf[total] = 0;
    return total;
}

static int file_equals(const char *path, const char *expect) {
    char buf[256];
    if (file_read_all(path, buf, sizeof(buf)) < 0) return 0;
    return strcmp(buf, expect) == 0;
}

static int wait_child_exit(int pid, int timeout_ms) {
    int st = 0;
    for (int i = 0; i < timeout_ms / 10; i++) {
        int r = waitpid(pid, &st, 1 /* WNOHANG */);
        if (r == pid) return (st >> 8) & 0xff;
        if (r < 0) return -1;
        usleep(10000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    return -2;
}

static int read_master_until(int fd, char *acc, int cap, const char *needle,
                             int timeout_ms) {
    int used = 0;
    acc[0] = 0;
    for (int i = 0; i < timeout_ms / 10; i++) {
        char tmp[256];
        isize n = read(fd, tmp, sizeof(tmp));
        if (n > 0) {
            for (isize k = 0; k < n && used + 1 < cap; k++) acc[used++] = tmp[k];
            acc[used] = 0;
            if (strstr(acc, needle)) return 1;
        } else {
            usleep(10000);
        }
    }
    return 0;
}

static int kstat_get(const char *key, unsigned long *out) {
    char buf[1024];
    if (file_read_all("/proc/kstats", buf, sizeof(buf)) <= 0) return 0;
    usize kl = strlen(key);
    char *p = buf;
    while (*p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == '=') {
            p += kl + 1;
            unsigned long v = 0;
            while (*p >= '0' && *p <= '9') {
                v = v * 10UL + (unsigned long)(*p - '0');
                p++;
            }
            *out = v;
            return 1;
        }
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
    }
    return 0;
}

static int proc_state_is(int pid, char want_state) {
    char buf[4096];
    int n = file_read_all("/proc/procs", buf, sizeof(buf));
    if (n <= 0) return 0;
    char *p = buf;
    while (*p) {
        char *eol = strchr(p, '\n');
        if (!eol) eol = p + strlen(p);
        /* parse: pid \t ppid \t state ... */
        char *c1 = strchr(p, '\t');
        if (c1 && c1 < eol) {
            int v = 0;
            int ok = 1;
            for (char *q = p; q < c1; q++) {
                if (*q < '0' || *q > '9') { ok = 0; break; }
                v = v * 10 + (*q - '0');
            }
            if (ok && v == pid) {
                char *c2 = strchr(c1 + 1, '\t');
                if (c2 && c2 < eol && c2[1] == want_state) return 1;
            }
        }
        if (*eol == 0) break;
        p = eol + 1;
    }
    return 0;
}

/* ---- 1. PTY + job control ---- */

static void on_sigint(int sig) {
    (void)sig;
    const char msg[] = "GOTINT\n";
    write(1, msg, sizeof(msg) - 1);
    _exit(42);
}

static int check_pty_job_control(void) {
    check_begin("pty_job_control");
    int master = posix_openpt(O_RDWR);
    if (master < 0) return check_end(0, "pty_job_control:posix_openpt");
    if (grantpt(master) != 0 || unlockpt(master) != 0)
        return check_end(0, "pty_job_control:grantpt_unlockpt");
    char *sl = ptsname(master);
    if (!sl || strncmp(sl, "/dev/pts/", 9) != 0)
        return check_end(0, "pty_job_control:ptsname");
    char slpath[64];
    strncpy(slpath, sl, sizeof(slpath) - 1);
    slpath[sizeof(slpath) - 1] = 0;
    int slave = open(slpath, O_RDWR);
    if (slave < 0) return check_end(0, "pty_job_control:open_slave");

    struct termios t;
    if (tcgetattr(slave, &t) != 0) return check_end(0, "pty_job_control:tcgetattr");
    if (!(t.c_lflag & ICANON) || !(t.c_lflag & ISIG) || !(t.c_lflag & ECHO))
        return check_end(0, "pty_job_control:termios_defaults");

    struct winsize ws;
    ws.ws_row = 24; ws.ws_col = 80; ws.ws_xpixel = 0; ws.ws_ypixel = 0;
    if (ioctl(master, TIOCSWINSZ, &ws) != 0)
        return check_end(0, "pty_job_control:TIOCSWINSZ");
    struct winsize ws2;
    memset(&ws2, 0, sizeof(ws2));
    if (ioctl(slave, TIOCGWINSZ, &ws2) != 0 || ws2.ws_row != 24 || ws2.ws_col != 80)
        return check_end(0, "pty_job_control:TIOCGWINSZ");

    /* canonical -> raw -> canonical round trip */
    struct termios raw = t;
    cfmakeraw(&raw);
    if (tcsetattr(slave, TCSANOW, &raw) != 0)
        return check_end(0, "pty_job_control:tcsetattr_raw");
    struct termios got;
    if (tcgetattr(slave, &got) != 0 || (got.c_lflag & ICANON) != 0)
        return check_end(0, "pty_job_control:tcgetattr_raw");
    if (tcsetattr(slave, TCSANOW, &t) != 0)
        return check_end(0, "pty_job_control:tcsetattr_restore");

    int nb = 1;
    if (ioctl(master, FIONBIO, &nb) != 0)
        return check_end(0, "pty_job_control:FIONBIO");

    /* ---- child 1: Ctrl-C -> SIGINT handler -> _exit(42) ---- */
    int pid1 = fork();
    if (pid1 < 0) return check_end(0, "pty_job_control:fork1");
    if (pid1 == 0) {
        setsid();
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0);
        dup2(slave, 1);
        dup2(slave, 2);
        if (slave > 2) close(slave);
        if (master > 2) close(master);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_sigint;
        sa.sa_flags = SA_RESTART;
        sigaction(SIGINT, &sa, NULL);
        write(1, "READY1\n", 7);
        char buf[64];
        for (;;) {
            isize n = read(0, buf, sizeof(buf));
            if (n > 0) {
                write(1, "ECHO1\n", 6);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n == 0) {
                break;
            }
        }
        _exit(7);
    }

    char acc[512];
    if (!read_master_until(master, acc, sizeof(acc), "READY1", 3000))
        return check_end(0, "pty_job_control:ready1");
    if (write(master, "hello\n", 6) != 6)
        return check_end(0, "pty_job_control:write_hello");
    if (!read_master_until(master, acc, sizeof(acc), "ECHO1", 3000))
        return check_end(0, "pty_job_control:echo1");
    if (write(master, "\x03", 1) != 1)
        return check_end(0, "pty_job_control:write_ctrlc");
    if (!read_master_until(master, acc, sizeof(acc), "GOTINT", 3000))
        return check_end(0, "pty_job_control:gotint");
    int code1 = wait_child_exit(pid1, 3000);
    if (code1 != 42) return check_end(0, "pty_job_control:ctrl_c_status");

    /* ---- child 2: Ctrl-Z -> SIGTSTP stop, SIGCONT via pidfd, SIGKILL ---- */
    int pid2 = fork();
    if (pid2 < 0) return check_end(0, "pty_job_control:fork2");
    if (pid2 == 0) {
        setsid();
        ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0);
        dup2(slave, 1);
        dup2(slave, 2);
        if (slave > 2) close(slave);
        if (master > 2) close(master);
        write(1, "READY2\n", 7);
        char buf[64];
        for (;;) {
            isize n = read(0, buf, sizeof(buf));
            if (n > 0) {
                write(1, "ECHO2\n", 6);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n == 0) {
                break;
            }
        }
        _exit(9);
    }
    if (!read_master_until(master, acc, sizeof(acc), "READY2", 3000))
        return check_end(0, "pty_job_control:ready2");
    if (write(master, "\x1a", 1) != 1)
        return check_end(0, "pty_job_control:write_ctrlz");

    int stopped = 0;
    for (int i = 0; i < 200; i++) {
        if (proc_state_is(pid2, 'T')) { stopped = 1; break; }
        usleep(10000);
    }
    if (!stopped) return check_end(0, "pty_job_control:ctrl_z_stop");

    int pfd = pidfd_open(pid2, 0);
    if (pfd < 0) return check_end(0, "pty_job_control:pidfd_open");
    if (pidfd_getpid(pfd) != pid2) return check_end(0, "pty_job_control:pidfd_getpid");
    if (pidfd_send_signal(pfd, SIGCONT, NULL, 0) != 0)
        return check_end(0, "pty_job_control:pidfd_sigcont");
    if (write(master, "resume\n", 7) != 7)
        return check_end(0, "pty_job_control:write_resume");
    if (!read_master_until(master, acc, sizeof(acc), "ECHO2", 3000))
        return check_end(0, "pty_job_control:echo2_after_cont");
    if (pidfd_send_signal(pfd, SIGKILL, NULL, 0) != 0)
        return check_end(0, "pty_job_control:pidfd_sigkill");
    int code2 = wait_child_exit(pid2, 3000);
    if (code2 < 0) return check_end(0, "pty_job_control:child2_reap");
    close(pfd);

    close(slave);
    close(master);
    return check_end(1, "");
}

/* ---- 2. inotify + epoll ---- */

static int check_inotify_epoll(void) {
    check_begin("inotify_epoll");
    mkdir("/tmp/p6_watch", 0755);
    unlink("/tmp/p6_watch/a.txt");
    unlink("/tmp/p6_watch/b.txt");

    int ino = inotify_init1(IN_NONBLOCK);
    if (ino < 0) return check_end(0, "inotify_epoll:init1");
    int wd = inotify_add_watch(ino, "/tmp/p6_watch",
                               IN_CREATE | IN_MODIFY | IN_CLOSE_WRITE |
                               IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO);
    if (wd < 0) return check_end(0, "inotify_epoll:add_watch");

    int ep = (int)syscall1(SYS_EPOLL_CREATE1, 0);
    if (ep < 0) return check_end(0, "inotify_epoll:epoll_create1");
    epoll_ev_t ev;
    ev.events = EPOLLIN_U;
    ev.data = 0x1234;
    if ((long)syscall4(SYS_EPOLL_CTL, (u64)ep, EPOLL_CTL_ADD_U, (u64)ino,
                       (u64)(usize)&ev) != 0)
        return check_end(0, "inotify_epoll:epoll_ctl");

    int fd = open("/tmp/p6_watch/a.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return check_end(0, "inotify_epoll:create_file");
    if (write(fd, "hello", 5) != 5) return check_end(0, "inotify_epoll:write_file");
    close(fd);

    epoll_ev_t out[4];
    int ne = (int)syscall4(SYS_EPOLL_WAIT, (u64)ep, (u64)(usize)out, 4, 1500);
    if (ne < 1) return check_end(0, "inotify_epoll:epoll_wait");
    if (out[0].events == 0) return check_end(0, "inotify_epoll:epoll_revents");

    unsigned seen_create = 0, seen_modify = 0, seen_close = 0;
    for (int iter = 0; iter < 32; iter++) {
        char buf[2048];
        isize r = read(ino, buf, sizeof(buf));
        if (r <= 0) break;
        int off = 0;
        while (off + (int)sizeof(yam_inotify_event_t) <= (int)r) {
            yam_inotify_event_t h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.mask & IN_CREATE) seen_create = 1;
            if (h.mask & IN_MODIFY) seen_modify = 1;
            if (h.mask & IN_CLOSE_WRITE) seen_close = 1;
            off += (int)sizeof(h) + (int)h.len;
            if (h.len > 256 || off > (int)r) break;
        }
    }
    if (!(seen_create && seen_modify && seen_close))
        return check_end(0, "inotify_epoll:create_modify_close_events");

    /* rename -> MOVED_FROM / MOVED_TO with matching cookie */
    if (rename("/tmp/p6_watch/a.txt", "/tmp/p6_watch/b.txt") < 0)
        return check_end(0, "inotify_epoll:rename");
    unsigned seen_from = 0, seen_to = 0, cookie_ok = 0;
    for (int iter = 0; iter < 32; iter++) {
        char buf[2048];
        isize r = read(ino, buf, sizeof(buf));
        if (r <= 0) break;
        int off = 0;
        while (off + (int)sizeof(yam_inotify_event_t) <= (int)r) {
            yam_inotify_event_t h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.mask & IN_MOVED_FROM) seen_from = h.cookie;
            if (h.mask & IN_MOVED_TO) {
                seen_to = h.cookie;
                if (seen_from && seen_to == seen_from) cookie_ok = 1;
            }
            off += (int)sizeof(h) + (int)h.len;
            if (h.len > 256 || off > (int)r) break;
        }
    }
    if (!(seen_from && seen_to && cookie_ok))
        return check_end(0, "inotify_epoll:moved_events");

    /* unlink -> DELETE */
    if (unlink("/tmp/p6_watch/b.txt") < 0)
        return check_end(0, "inotify_epoll:unlink");
    unsigned seen_delete = 0;
    for (int iter = 0; iter < 32; iter++) {
        char buf[2048];
        isize r = read(ino, buf, sizeof(buf));
        if (r <= 0) break;
        int off = 0;
        while (off + (int)sizeof(yam_inotify_event_t) <= (int)r) {
            yam_inotify_event_t h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.mask & IN_DELETE) seen_delete = 1;
            off += (int)sizeof(h) + (int)h.len;
            if (h.len > 256 || off > (int)r) break;
        }
    }
    if (!seen_delete) return check_end(0, "inotify_epoll:delete_event");

    /* rm_watch -> IN_IGNORED */
    if (inotify_rm_watch(ino, wd) != 0)
        return check_end(0, "inotify_epoll:rm_watch");
    unsigned seen_ignored = 0;
    for (int iter = 0; iter < 32; iter++) {
        char buf[2048];
        isize r = read(ino, buf, sizeof(buf));
        if (r <= 0) break;
        int off = 0;
        while (off + (int)sizeof(yam_inotify_event_t) <= (int)r) {
            yam_inotify_event_t h;
            memcpy(&h, buf + off, sizeof(h));
            if (h.mask & IN_IGNORED) seen_ignored = 1;
            off += (int)sizeof(h) + (int)h.len;
            if (h.len > 256 || off > (int)r) break;
        }
    }
    if (!seen_ignored) return check_end(0, "inotify_epoll:ignored_event");

    close(ep);
    close(ino);
    return check_end(1, "");
}

/* ---- 3. pidfd + posix_spawn / posix_spawnp ---- */

static int parse_two_ints(const char *s, int *a, int *b) {
    int vals[2] = {0, 0};
    int idx = 0;
    int cur = 0, has = 0;
    for (const char *p = s; *p && idx < 2; p++) {
        if (*p >= '0' && *p <= '9') {
            cur = cur * 10 + (*p - '0');
            has = 1;
        } else if (has) {
            vals[idx++] = cur;
            cur = 0;
            has = 0;
        }
    }
    if (has && idx < 2) vals[idx++] = cur;
    if (idx < 2) return 0;
    *a = vals[0];
    *b = vals[1];
    return 1;
}

static int check_pidfd_spawn(void) {
    check_begin("pidfd_spawn");
    mkdir("/tmp/p6_spawn", 0755);
    unlink("/tmp/p6_spawn/out.txt");
    unlink("/tmp/p6_spawn/rel.txt");
    unlink("/tmp/p6_spawn/pg.txt");

    char *envp[] = { "PATH=/bin:/usr/bin:/sbin:/usr/sbin", "HOME=/", "OS=YamOS", NULL };

    /* (a) posix_spawnp + addopen stdout redirection */
    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0)
        return check_end(0, "pidfd_spawn:fa_init");
    if (posix_spawn_file_actions_addopen(&fa, 1, "/tmp/p6_spawn/out.txt",
                                         O_WRONLY | O_CREAT | O_TRUNC, 0644) != 0)
        return check_end(0, "pidfd_spawn:addopen");
    int pid = 0;
    char *argv1[] = { "ysh", "-c", "echo REDIR", NULL };
    int rc = posix_spawnp(&pid, "ysh", &fa, NULL, argv1, envp);
    if (rc != 0) return check_end(0, "pidfd_spawn:spawnp");
    posix_spawn_file_actions_destroy(&fa);
    if (wait_child_exit(pid, 4000) != 0)
        return check_end(0, "pidfd_spawn:redir_exit");
    if (!file_equals("/tmp/p6_spawn/out.txt", "REDIR\n"))
        return check_end(0, "pidfd_spawn:redir_content");

    /* (b) addchdir_np: relative redirection lands in changed cwd */
    if (posix_spawn_file_actions_init(&fa) != 0)
        return check_end(0, "pidfd_spawn:fa_init2");
    if (posix_spawn_file_actions_addchdir_np(&fa, "/tmp/p6_spawn") != 0)
        return check_end(0, "pidfd_spawn:addchdir");
    char *argv2[] = { "ysh", "-c", "echo REL > rel.txt", NULL };
    rc = posix_spawnp(&pid, "ysh", &fa, NULL, argv2, envp);
    if (rc != 0) return check_end(0, "pidfd_spawn:spawnp_chdir");
    posix_spawn_file_actions_destroy(&fa);
    if (wait_child_exit(pid, 4000) != 0)
        return check_end(0, "pidfd_spawn:chdir_exit");
    if (!file_equals("/tmp/p6_spawn/rel.txt", "REL\n"))
        return check_end(0, "pidfd_spawn:chdir_content");

    /* (c) posix_spawnattr SETPGROUP: helper mode prints "pid pgid" */
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) != 0)
        return check_end(0, "pidfd_spawn:attr_init");
    if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP) != 0 ||
        posix_spawnattr_setpgroup(&attr, 0) != 0)
        return check_end(0, "pidfd_spawn:attr_pgroup");
    if (posix_spawn_file_actions_init(&fa) != 0)
        return check_end(0, "pidfd_spawn:fa_init3");
    if (posix_spawn_file_actions_addopen(&fa, 1, "/tmp/p6_spawn/pg.txt",
                                         O_WRONLY | O_CREAT | O_TRUNC, 0644) != 0)
        return check_end(0, "pidfd_spawn:addopen_pg");
    char *argv3[] = { "posix-conformance", "pgid", NULL };
    rc = posix_spawnp(&pid, "posix-conformance", &fa, &attr, argv3, envp);
    if (rc != 0) return check_end(0, "pidfd_spawn:spawnp_pg");
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    if (wait_child_exit(pid, 4000) != 0)
        return check_end(0, "pidfd_spawn:pg_exit");
    char pgbuf[64];
    if (file_read_all("/tmp/p6_spawn/pg.txt", pgbuf, sizeof(pgbuf)) <= 0)
        return check_end(0, "pidfd_spawn:pg_read");
    int cpid = 0, cpgid = 0;
    if (!parse_two_ints(pgbuf, &cpid, &cpgid) || cpid != pid || cpgid != pid)
        return check_end(0, "pidfd_spawn:pgroup_attr");

    /* (d) pidfd_open / pidfd_getpid / pidfd_send_signal on a live child */
    int spid = fork();
    if (spid < 0) return check_end(0, "pidfd_spawn:fork_sleep");
    if (spid == 0) {
        for (;;) usleep(50000);
    }
    int pfd = pidfd_open(spid, 0);
    if (pfd < 0) return check_end(0, "pidfd_spawn:pidfd_open");
    if (pidfd_getpid(pfd) != spid) return check_end(0, "pidfd_spawn:pidfd_getpid");
    if (pidfd_send_signal(pfd, 0, NULL, 0) != 0)
        return check_end(0, "pidfd_spawn:pidfd_sig0");
    if (pidfd_send_signal(pfd, SIGKILL, NULL, 0) != 0)
        return check_end(0, "pidfd_spawn:pidfd_sigkill");
    int scode = wait_child_exit(spid, 3000);
    if (scode < 0) return check_end(0, "pidfd_spawn:pidfd_reap");
    close(pfd);

    return check_end(1, "");
}

/* ---- 4. dlopen load/unload cycle ---- */

typedef int (*plug_fn_t)(int);

static int check_dlopen_cycle(void) {
    check_begin("dlopen_cycle");
    for (int cyc = 0; cyc < 2; cyc++) {
        void *h = dlopen("/lib/libyamplug.so", RTLD_NOW);
        if (!h) return check_end(0, "dlopen_cycle:dlopen");
        void *sym = dlsym(h, "plug_compute");
        if (!sym) return check_end(0, "dlopen_cycle:dlsym");
        plug_fn_t fn = NULL;
        memcpy(&fn, &sym, sizeof(fn));
        if (!fn) return check_end(0, "dlopen_cycle:cast");
        int v = fn(5);
        if (v != 82) return check_end(0, "dlopen_cycle:call");
        if (dlclose(h) != 0) return check_end(0, "dlopen_cycle:dlclose");
    }
    void *bad = dlopen("/lib/no-such-plugin.so", RTLD_NOW);
    if (bad != NULL || dlerror() == NULL)
        return check_end(0, "dlopen_cycle:error_path");
    return check_end(1, "");
}

/* ---- 5. system() / popen() ---- */

static int check_system_popen(void) {
    check_begin("system_popen");
    if (system(NULL) == 0) return check_end(0, "system_popen:system_null");
    unlink("/tmp/p6_sys.txt");
    int rc = system("echo SYS_OK > /tmp/p6_sys.txt");
    if (rc != 0) return check_end(0, "system_popen:system_rc");
    if (!file_equals("/tmp/p6_sys.txt", "SYS_OK\n"))
        return check_end(0, "system_popen:system_file");

    FILE *fp = popen("echo POPEN_OK", "r");
    if (!fp) return check_end(0, "system_popen:popen");
    char buf[128];
    char *line = fgets(buf, (int)sizeof(buf), fp);
    if (!line || strncmp(buf, "POPEN_OK", 8) != 0)
        return check_end(0, "system_popen:popen_read");
    int prc = pclose(fp);
    if (prc != 0) return check_end(0, "system_popen:pclose");
    return check_end(1, "");
}

/* ---- 6. curated static Linux x86_64 ELF smoke tests ---- */

static int check_linux_abi(void) {
    check_begin("linux_abi");
    char *envp[] = { "PATH=/bin:/usr/bin", NULL };
    posix_spawn_file_actions_t fa;

    /* linux-smoke: Linux write/getpid/getppid/uname/exit */
    unlink("/tmp/p6_linux.txt");
    if (posix_spawn_file_actions_init(&fa) != 0)
        return check_end(0, "linux_abi:fa_init");
    if (posix_spawn_file_actions_addopen(&fa, 1, "/tmp/p6_linux.txt",
                                         O_WRONLY | O_CREAT | O_TRUNC, 0644) != 0)
        return check_end(0, "linux_abi:addopen");
    int pid = 0;
    char *argv1[] = { "linux-smoke", NULL };
    int rc = posix_spawn(&pid, "/bin/linux-smoke", &fa, NULL, argv1, envp);
    if (rc != 0) return check_end(0, "linux_abi:spawn_smoke");
    posix_spawn_file_actions_destroy(&fa);
    if (wait_child_exit(pid, 4000) != 0)
        return check_end(0, "linux_abi:smoke_exit");
    if (!file_equals("/tmp/p6_linux.txt", "LINUX_SMOKE PASS\n"))
        return check_end(0, "linux_abi:smoke_output");

    /* linux-fs: Linux openat/write/read/close/unlinkat/exit */
    unlink("/tmp/p6_linux_fs.txt");
    unlink("/tmp/p6_linuxfs.txt");
    if (posix_spawn_file_actions_init(&fa) != 0)
        return check_end(0, "linux_abi:fa_init2");
    if (posix_spawn_file_actions_addopen(&fa, 1, "/tmp/p6_linuxfs.txt",
                                         O_WRONLY | O_CREAT | O_TRUNC, 0644) != 0)
        return check_end(0, "linux_abi:addopen2");
    char *argv2[] = { "linux-fs", NULL };
    rc = posix_spawn(&pid, "/bin/linux-fs", &fa, NULL, argv2, envp);
    if (rc != 0) return check_end(0, "linux_abi:spawn_fs");
    posix_spawn_file_actions_destroy(&fa);
    if (wait_child_exit(pid, 4000) != 0)
        return check_end(0, "linux_abi:fs_exit");
    if (!file_equals("/tmp/p6_linuxfs.txt", "LINUX_FS PASS\n"))
        return check_end(0, "linux_abi:fs_output");
    return check_end(1, "");
}

/* ---- 7. Phase 0 Sovereign Foundation POSIX & Time Guard checks ---- */

static int check_sovereign_posix(void) {
    check_begin("sovereign_posix");

    /* (a) statvfs returns real non-zero filesystem capacity on / and /tmp */
    yam_statvfs_t sv;
    memset(&sv, 0, sizeof(sv));
    if ((long)syscall2(SYS_STATVFS, (u64)(usize)"/", (u64)(usize)&sv) != 0 ||
        sv.f_bsize == 0 || sv.f_blocks == 0)
        return check_end(0, "sovereign_posix:statvfs");

    /* (b) utimensat + futimens update mtime and persist in stat() */
    const char *tf = "/tmp/p0_utime.txt";
    unlink(tf);
    int fd = open(tf, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return check_end(0, "sovereign_posix:utime_open");
    write(fd, "ts", 2);
    yam_timespec_t times[2];
    times[0].tv_sec = 1700000000LL;
    times[0].tv_nsec = 0;
    times[1].tv_sec = 1700000120LL;
    times[1].tv_nsec = 0;
    if ((long)syscall4(SYS_UTIMENSAT, (u64)(i64)fd, 0, (u64)(usize)times, 0) != 0) {
        close(fd);
        return check_end(0, "sovereign_posix:futimens");
    }
    close(fd);
    yam_stat_t st;
    memset(&st, 0, sizeof(st));
    if ((long)syscall2(SYS_STAT, (u64)(usize)tf, (u64)(usize)&st) != 0 ||
        (i64)st.mtime != 1700000120LL)
        return check_end(0, "sovereign_posix:futimens_stat");

    /* (c) mkfifo create + stat(S_IFIFO) + read/write + unlink */
    const char *fp = "/tmp/p0_fifo";
    unlink(fp);
    if ((long)syscall2(SYS_MKFIFO, (u64)(usize)fp, 0644) != 0)
        return check_end(0, "sovereign_posix:mkfifo");
    memset(&st, 0, sizeof(st));
    if ((long)syscall2(SYS_STAT, (u64)(usize)fp, (u64)(usize)&st) != 0 ||
        (st.mode & YAM_S_IFMT) != YAM_S_IFIFO)
        return check_end(0, "sovereign_posix:mkfifo_stat");
    int ffd = open(fp, O_RDWR);
    if (ffd < 0) return check_end(0, "sovereign_posix:mkfifo_open");
    if (write(ffd, "FIFO_OK", 7) != 7) { close(ffd); return check_end(0, "sovereign_posix:mkfifo_write"); }
    char fbuf[16];
    memset(fbuf, 0, sizeof(fbuf));
    if (read(ffd, fbuf, 7) != 7 || strcmp(fbuf, "FIFO_OK") != 0) {
        close(ffd);
        return check_end(0, "sovereign_posix:mkfifo_read");
    }
    close(ffd);
    unlink(fp);

    /* (d) copy_file_range + splice */
    const char *srcp = "/tmp/p0_cfr_src";
    const char *dstp = "/tmp/p0_cfr_dst";
    unlink(srcp);
    unlink(dstp);
    int sfd = open(srcp, O_RDWR | O_CREAT | O_TRUNC, 0644);
    int dfd = open(dstp, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (sfd < 0 || dfd < 0) return check_end(0, "sovereign_posix:cfr_open");
    write(sfd, "CFR_DATA_0123456789", 19);
    i64 off_in = 0, off_out = 0;
    long copied = (long)syscall6(SYS_COPY_FILE_RANGE, (u64)sfd, (u64)(usize)&off_in,
                                 (u64)dfd, (u64)(usize)&off_out, 19, 0);
    if (copied != 19 || off_in != 19 || off_out != 19) {
        close(sfd); close(dfd);
        return check_end(0, "sovereign_posix:copy_file_range");
    }
    int pfd[2] = {-1, -1};
    if ((long)syscall1(SYS_PIPE, (u64)(usize)pfd) != 0) { close(sfd); close(dfd); return check_end(0, "sovereign_posix:splice_pipe"); }
    i64 sp_off = 0;
    long sp1 = (long)syscall6(SYS_SPLICE, (u64)sfd, (u64)(usize)&sp_off, (u64)pfd[1], 0, 19, 0);
    char sbuf[32];
    memset(sbuf, 0, sizeof(sbuf));
    if (sp1 != 19 || read(pfd[0], sbuf, 19) != 19 || strcmp(sbuf, "CFR_DATA_0123456789") != 0) {
        close(pfd[0]); close(pfd[1]); close(sfd); close(dfd);
        return check_end(0, "sovereign_posix:splice");
    }
    /* Negative check: splice between two regular files must return -EINVAL */
    long sp_bad = (long)syscall6(SYS_SPLICE, (u64)sfd, 0, (u64)dfd, 0, 4, 0);
    close(pfd[0]); close(pfd[1]); close(sfd); close(dfd);
    unlink(srcp);
    unlink(dstp);
    unlink(tf);
    if (sp_bad >= 0) return check_end(0, "sovereign_posix:splice_rejects_reg_reg");

    /* (e) waitid WNOWAIT + WEXITED */
    int wpid = fork();
    if (wpid < 0) return check_end(0, "sovereign_posix:waitid_fork");
    if (wpid == 0) _exit(37);
    yam_waitid_info_t wi;
    memset(&wi, 0, sizeof(wi));
    if ((long)syscall4(SYS_WAITID, YAM_P_PID, (u64)wpid, (u64)(usize)&wi, YAM_WEXITED | YAM_WNOWAIT) != 0 ||
        wi.si_pid != wpid || wi.si_status != 37 || wi.si_code != YAM_CLD_EXITED)
        return check_end(0, "sovereign_posix:waitid_nowait");
    memset(&wi, 0, sizeof(wi));
    if ((long)syscall4(SYS_WAITID, YAM_P_PID, (u64)wpid, (u64)(usize)&wi, YAM_WEXITED) != 0 ||
        wi.si_pid != wpid || wi.si_status != 37)
        return check_end(0, "sovereign_posix:waitid_reap");

    /* (f) unprivileged clock_settime must return -1 / EPERM */
    int cpid = fork();
    if (cpid < 0) return check_end(0, "sovereign_posix:clock_fork");
    if (cpid == 0) {
        (void)syscall2(SYS_SETUID, 1000u, (u64)-1);
        yam_timespec_t cts;
        cts.tv_sec = 1700000000LL;
        cts.tv_nsec = 0;
        long r = (long)syscall3(SYS_CLOCK_SETTIME, 0, (u64)(usize)&cts, YAM_CLOCK_SET_STEP);
        _exit((r == -EPERM) ? 0 : 1);
    }
    if (wait_child_exit(cpid, 3000) != 0)
        return check_end(0, "sovereign_posix:clock_settime_eperm");

    return check_end(1, "");
}

/* ---- 8. zero-leak counters ---- */

static int check_leaks(unsigned long c0, unsigned long r0, unsigned long f0,
                       unsigned long pa0, unsigned long pf0) {
    check_begin("leak_check");
    unsigned long c1 = 0, r1 = 0, f1 = 0, pa1 = 0, pf1 = 0;
    if (!kstat_get("lifetime_tasks_created", &c1) ||
        !kstat_get("lifetime_tasks_reaped", &r1) ||
        !kstat_get("lifetime_task_objects_freed", &f1) ||
        !kstat_get("pipe_allocs", &pa1) ||
        !kstat_get("pipe_frees", &pf1))
        return check_end(0, "leak_check:kstats_parse");
    unsigned long dc = c1 - c0, dr = r1 - r0, df = f1 - f0;
    unsigned long dpa = pa1 - pa0, dpf = pf1 - pf0;
    if (dc == 0 || dc != dr || dc != df)
        return check_end(0, "leak_check:task_counters");
    if (dpa != dpf)
        return check_end(0, "leak_check:pipe_counters");
    return check_end(1, "");
}

int main(int argc, char **argv) {
    /* helper mode for the posix_spawnattr SETPGROUP test */
    if (argc >= 2 && strcmp(argv[1], "pgid") == 0) {
        printf("%d %d\n", getpid(), getpgrp());
        return 0;
    }

    unsigned long c0 = 0, r0 = 0, f0 = 0, pa0 = 0, pf0 = 0;
    (void)kstat_get("lifetime_tasks_created", &c0);
    (void)kstat_get("lifetime_tasks_reaped", &r0);
    (void)kstat_get("lifetime_task_objects_freed", &f0);
    (void)kstat_get("pipe_allocs", &pa0);
    (void)kstat_get("pipe_frees", &pf0);

    check_pty_job_control();
    check_inotify_epoll();
    check_pidfd_spawn();
    check_dlopen_cycle();
    check_system_popen();
    check_linux_abi();
    check_sovereign_posix();
    check_leaks(c0, r0, f0, pa0, pf0);

    if (g_pass == g_total) {
        printf("POSIX_CONF PASS %d/%d\n", g_pass, g_total);
        return 0;
    }
    printf("POSIX_CONF FAIL %d/%d %s\n", g_pass, g_total,
           g_fail[0] ? g_fail : "unknown");
    return 1;
}
