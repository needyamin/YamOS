#include "stdio.h"
#include "stdlib.h"
#include "unistd.h"
#include "../libyam/syscall.h"

void _start(int argc, char **argv, char **envp);
int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    exit(main(argc, argv));
}

typedef struct {
    int fd;
    u16 events;
    u16 revents;
} p1_pollfd_t;

#define POLLIN   0x001
#define POLLOUT  0x004
#define POLLNVAL 0x020

int main(int argc, char **argv) {
    (void)argc; (void)argv;

    enum { TARGET_FDS = 50000, PROC_TOTAL = 1000, BATCH = 16 };

    yam_rlimit_t rl = { 65536, 65536 }, got = { 0, 0 };
    if ((i64)syscall2(SYS_SETRLIMIT, YAM_RLIMIT_NOFILE, (u64)(usize)&rl) < 0 ||
        (i64)syscall2(SYS_GETRLIMIT, YAM_RLIMIT_NOFILE, (u64)(usize)&got) < 0 ||
        got.rlim_cur < 65536) {
        printf("P1_FD_TEST FAIL setrlimit/getrlimit cur=%lu\n", (unsigned long)got.rlim_cur);
        return 1;
    }

    int base_fd = open("/etc/motd", O_RDONLY);
    if (base_fd < 0) base_fd = open("/bin/hello", O_RDONLY);
    if (base_fd < 0) {
        printf("P1_FD_TEST FAIL base open\n");
        return 2;
    }

    int *fds = (int *)malloc(TARGET_FDS * sizeof(int));
    p1_pollfd_t *pfds = (p1_pollfd_t *)malloc(TARGET_FDS * sizeof(p1_pollfd_t));
    if (!fds || !pfds) {
        printf("P1_FD_TEST FAIL malloc\n");
        return 3;
    }

    int opened = 0;
    fds[opened++] = base_fd;
    while (opened < TARGET_FDS) {
        int d = (int)(i64)syscall1(SYS_DUP, (u64)base_fd);
        if (d < 0) {
            printf("P1_FD_TEST FAIL dup at %d\n", opened);
            return 4;
        }
        fds[opened++] = d;
    }

    int pfd[2];
    if ((i64)syscall1(SYS_PIPE, (u64)(usize)pfd) < 0) {
        printf("P1_FD_TEST FAIL pipe\n");
        return 5;
    }
    const char ch = 'Z';
    if (write(pfd[1], &ch, 1) != 1) {
        printf("P1_FD_TEST FAIL pipe write\n");
        return 6;
    }

    for (int i = 0; i < TARGET_FDS; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    /* Replace slot 49999 temporarily in poll check with readable pipe endpoint. */
    int last_saved = fds[TARGET_FDS - 1];
    close(last_saved);
    if ((int)(i64)syscall2(SYS_DUP2, (u64)pfd[0], (u64)last_saved) != last_saved) {
        printf("P1_FD_TEST FAIL dup2 high fd %d\n", last_saved);
        return 7;
    }

    i64 prc = (i64)syscall3(SYS_POLL, (u64)(usize)pfds, (u64)TARGET_FDS, 0);
    if (prc != TARGET_FDS || !(pfds[TARGET_FDS - 1].revents & POLLIN)) {
        printf("P1_FD_TEST FAIL poll count=%ld last_rev=0x%x\n",
               (long)prc, pfds[TARGET_FDS - 1].revents);
        return 8;
    }

    close(pfd[0]);
    close(pfd[1]);
    for (int i = 0; i < TARGET_FDS; i++) {
        if (close(fds[i]) < 0) {
            printf("P1_FD_TEST FAIL close fd=%d\n", fds[i]);
            return 9;
        }
    }
    free(pfds);
    free(fds);

    /* 1,000 child processes spawned + reaped via intrusive child lists. */
    yam_sched_info_t s0, s1;
    syscall1(SYS_SCHED_INFO, (u64)(usize)&s0);

    for (int base = 0; base < PROC_TOTAL; base += BATCH) {
        int count = (PROC_TOTAL - base < BATCH) ? (PROC_TOTAL - base) : BATCH;
        pid_t pids[BATCH];
        for (int j = 0; j < count; j++) {
            pid_t p = fork();
            if (p < 0) {
                printf("P1_FD_TEST FAIL fork at %d\n", base + j);
                return 10;
            }
            if (p == 0) {
                _exit((base + j) & 0x7F);
            }
            pids[j] = p;
        }
        for (int j = 0; j < count; j++) {
            int st = 0;
            pid_t w = waitpid(pids[j], &st, 0);
            int code = (st >> 8) & 0xFF;
            if (w != pids[j] || code != ((base + j) & 0x7F)) {
                printf("P1_FD_TEST FAIL waitpid pid=%d w=%d code=%d\n", pids[j], w, code);
                return 11;
            }
        }
    }

    syscall1(SYS_SLEEPMS, 30);
    for (int y = 0; y < 8; y++) syscall0(SYS_YIELD);
    syscall1(SYS_SCHED_INFO, (u64)(usize)&s1);

    u64 d_fork = s1.lifetime_processes_forked - s0.lifetime_processes_forked;
    u64 d_fdt  = s1.lifetime_fd_tables_closed - s0.lifetime_fd_tables_closed;
    u64 d_cre  = s1.lifetime_tasks_created - s0.lifetime_tasks_created;
    u64 d_reap = s1.lifetime_tasks_reaped - s0.lifetime_tasks_reaped;

    printf("[P1_FD] fds=%d poll=%ld procs=%lu fdt_closed=%lu reaped=%lu\n",
           TARGET_FDS, (long)prc, (unsigned long)d_fork,
           (unsigned long)d_fdt, (unsigned long)d_reap);

    if (d_fork < PROC_TOTAL || d_fork != d_fdt || d_cre != d_reap) {
        printf("P1_FD_TEST FAIL counters fork=%lu fdt=%lu cre=%lu reap=%lu\n",
               (unsigned long)d_fork, (unsigned long)d_fdt,
               (unsigned long)d_cre, (unsigned long)d_reap);
        return 12;
    }

    printf("P1_FD_TEST PASS fds=%d procs=%d\n", TARGET_FDS, PROC_TOTAL);
    return 0;
}
