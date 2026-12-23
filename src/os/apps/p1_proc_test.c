#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "pthread.h"
#include "signal.h"
#include "unistd.h"
#include "fcntl.h"
#include "sys/stat.h"
#include "errno.h"
#include "../libyam/syscall.h"

void _start(int argc, char **argv, char **envp);
int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}

/* ---- 1. Thread-group exit_group test ---- */
static void *spinner_thread(void *arg) {
    volatile int *ready = (volatile int *)arg;
    __atomic_fetch_add(ready, 1, __ATOMIC_RELEASE);
    for (;;) syscall1(SYS_SLEEPMS, 20);
    return NULL;
}

static int test_exit_group(void) {
    yam_sched_info_t s0, s1;
    syscall1(SYS_SCHED_INFO, (u64)(usize)&s0);

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        volatile int ready = 0;
        pthread_t th[4];
        for (int i = 0; i < 4; i++) {
            if (pthread_create(&th[i], NULL, spinner_thread, (void *)&ready) != 0) {
                syscall1(SYS_EXIT_GROUP, 9);
            }
        }
        while (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) < 4) syscall0(SYS_YIELD);
        syscall1(SYS_EXIT_GROUP, 42);
        __builtin_unreachable();
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || ((st >> 8) & 0xFF) != 42) {
        printf("P1_PROC_TEST FAIL exit_group status=0x%x\n", st);
        return -2;
    }
    syscall1(SYS_SLEEPMS, 40);
    for (int i = 0; i < 8; i++) syscall0(SYS_YIELD);
    syscall1(SYS_SCHED_INFO, (u64)(usize)&s1);

    u64 d_cre = s1.lifetime_tasks_created - s0.lifetime_tasks_created;
    u64 d_reap = s1.lifetime_tasks_reaped - s0.lifetime_tasks_reaped;
    if (d_cre < 5 || d_cre != d_reap) {
        printf("P1_PROC_TEST FAIL exit_group leaked tasks cre=%lu reap=%lu\n",
               (unsigned long)d_cre, (unsigned long)d_reap);
        return -3;
    }
    return 0;
}

/* ---- 2. Robust futex + requeue + bitset + abstime timeout ---- */
typedef struct {
    yam_robust_list_t node;
    volatile int lock;
} robust_node_t;

static volatile int g_rb_lock_word = 0;
static volatile int g_rb_tid = 0;

static void *robust_dying_owner(void *arg) {
    robust_node_t *rn = (robust_node_t *)arg;
    yam_robust_list_head_t head;
    head.list.next = (u64)(usize)&rn->node;
    rn->node.next = (u64)(usize)&head.list;
    head.futex_offset = (long)((u8 *)&rn->lock - (u8 *)&rn->node);
    head.list_op_pending = 0;

    syscall2(SYS_SET_ROBUST_LIST, (u64)(usize)&head, sizeof(head));
    int my_tid = (int)getpid();
    __atomic_store_n(&rn->lock, my_tid, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rb_tid, my_tid, __ATOMIC_RELEASE);
    /* Die without unlocking so kernel marks FUTEX_OWNER_DIED + wakes waiter. */
    syscall1(SYS_THREAD_EXIT, 0);
    __builtin_unreachable();
}

static volatile int g_rq_f1 = 0;
static volatile int g_rq_f2 = 0;
static volatile int g_rq_woken = 0;

static volatile int g_wop_f1 = 0;
static volatile int g_wop_f2 = 0;
static volatile int g_wop_woken = 0;

static void *wakeop_waiter(void *arg) {
    (void)arg;
    i64 rc = (i64)syscall6(SYS_FUTEX, (u64)(usize)&g_wop_f1, FUTEX_WAIT, 0, 0, 0, 0);
    if (rc == 0) __atomic_fetch_add(&g_wop_woken, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void *requeue_waiter(void *arg) {
    (void)arg;
    syscall6(SYS_FUTEX, (u64)(usize)&g_rq_f1, FUTEX_WAIT_BITSET, 0, 0, 0, 0x04);
    __atomic_fetch_add(&g_rq_woken, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int test_futex_and_robust(void) {
    /* Timed out FUTEX_WAIT must return -ETIMEDOUT */
    int tw = 123;
    yam_timespec_t rel = { 0, 20000000 }; /* 20ms */
    i64 trc = (i64)syscall6(SYS_FUTEX, (u64)(usize)&tw, FUTEX_WAIT, 123,
                            (u64)(usize)&rel, 0, 0);
    if (trc != -ETIMEDOUT) {
        printf("P1_PROC_TEST FAIL futex timeout rc=%ld\n", (long)trc);
        return -4;
    }

    /* Bitset wait + CMP_REQUEUE + wake on f2 */
    g_rq_f1 = 0;
    g_rq_f2 = 0;
    g_rq_woken = 0;
    pthread_t rw;
    if (pthread_create(&rw, NULL, requeue_waiter, NULL) != 0) return -5;
    syscall1(SYS_SLEEPMS, 15);
    g_rq_f1 = 1;
    /* Wake 0 with bitset mismatch shouldn't wake */
    i64 w0 = (i64)syscall6(SYS_FUTEX, (u64)(usize)&g_rq_f1, FUTEX_WAKE_BITSET, 1, 0, 0, 0x02);
    if (w0 != 0) {
        printf("P1_PROC_TEST FAIL futex wake_bitset wrong mask=%ld\n", (long)w0);
        return -6;
    }
    i64 rq = (i64)syscall6(SYS_FUTEX, (u64)(usize)&g_rq_f1, FUTEX_CMP_REQUEUE,
                           0, 1, (u64)(usize)&g_rq_f2, 1);
    if (rq < 1) {
        printf("P1_PROC_TEST FAIL cmp_requeue rc=%ld\n", (long)rq);
        return -7;
    }
    i64 w1 = (i64)syscall6(SYS_FUTEX, (u64)(usize)&g_rq_f2, FUTEX_WAKE, 1, 0, 0, 0);
    pthread_join(rw, NULL);
    if (w1 != 1 || g_rq_woken != 1) {
        printf("P1_PROC_TEST FAIL requeue wakeup w1=%ld woken=%d\n", (long)w1, g_rq_woken);
        return -8;
    }

    /* FUTEX_WAKE_OP: op on uaddr2 + conditional wake on uaddr */
    g_wop_f1 = 0;
    g_wop_f2 = 5;
    g_wop_woken = 0;
    pthread_t wo;
    if (pthread_create(&wo, NULL, wakeop_waiter, NULL) != 0) return -14;
    syscall1(SYS_SLEEPMS, 15);
    g_wop_f1 = 1;
    u32 wop_enc = FUTEX_OP(FUTEX_OP_ADD, 3, FUTEX_OP_CMP_EQ, 5);
    i64 wr = (i64)syscall6(SYS_FUTEX, (u64)(usize)&g_wop_f1, FUTEX_WAKE_OP,
                           1, 1, (u64)(usize)&g_wop_f2, wop_enc);
    pthread_join(wo, NULL);
    if (wr != 1 || g_wop_f2 != 8 || g_wop_woken != 1) {
        printf("P1_PROC_TEST FAIL wake_op rc=%ld f2=%d woken=%d\n",
               (long)wr, g_wop_f2, g_wop_woken);
        return -15;
    }
    /* Condition false: op still applied, no wake on uaddr */
    g_wop_f2 = 10;
    wop_enc = FUTEX_OP(FUTEX_OP_SET, 7, FUTEX_OP_CMP_EQ, 5);
    i64 wr2 = (i64)syscall6(SYS_FUTEX, (u64)(usize)&g_wop_f1, FUTEX_WAKE_OP,
                            1, 1, (u64)(usize)&g_wop_f2, wop_enc);
    if (wr2 != 0 || g_wop_f2 != 7) {
        printf("P1_PROC_TEST FAIL wake_op false rc=%ld f2=%d\n", (long)wr2, g_wop_f2);
        return -16;
    }

    /* Robust list owner death */
    robust_node_t rn;
    rn.node.next = 0;
    rn.lock = 0;
    g_rb_lock_word = 0;
    pthread_t rt;
    if (pthread_create(&rt, NULL, robust_dying_owner, &rn) != 0) return -9;
    pthread_join(rt, NULL);
    int after = __atomic_load_n(&rn.lock, __ATOMIC_ACQUIRE);
    if ((after & (int)FUTEX_OWNER_DIED) == 0) {
        printf("P1_PROC_TEST FAIL robust FUTEX_OWNER_DIED not set val=0x%x\n", after);
        return -10;
    }
    return 0;
}

/* ---- 3. POSIX sigaltstack + ucontext_t sigreturn test ---- */
static volatile sig_atomic_t g_sig_ran = 0;
static volatile u64 g_sig_sp = 0;
static u8 g_altstack_buf[SIGSTKSZ] __attribute__((aligned(16)));

static void alt_handler(int sig, siginfo_t *info, void *uctx) {
    u64 sp_now = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(sp_now));
    g_sig_sp = sp_now;
    ucontext_t *uc = (ucontext_t *)uctx;
    if (sig == SIGUSR1 && info && info->si_signo == SIGUSR1 && uc && uc->uc_mcontext.rsp != 0) {
        g_sig_ran = 1;
    }
}

static int test_signals(void) {
    stack_t ss;
    ss.ss_sp = g_altstack_buf;
    ss.ss_flags = 0;
    ss.ss_size = sizeof(g_altstack_buf);
    if (sigaltstack(&ss, NULL) != 0) {
        printf("P1_PROC_TEST FAIL sigaltstack\n");
        return -11;
    }

    struct sigaction sa;
    sa.sa_handler = NULL;
    sa.sa_sigaction = alt_handler;
    sa.sa_mask = 0;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        printf("P1_PROC_TEST FAIL sigaction\n");
        return -12;
    }

    g_sig_ran = 0;
    g_sig_sp = 0;
    raise(SIGUSR1);

    if (!g_sig_ran ||
        g_sig_sp < (u64)(usize)g_altstack_buf ||
        g_sig_sp >= (u64)(usize)g_altstack_buf + sizeof(g_altstack_buf)) {
        printf("P1_PROC_TEST FAIL handler ran=%d sp=0x%lx alt=[0x%lx..0x%lx)\n",
               g_sig_ran, (unsigned long)g_sig_sp,
               (unsigned long)(usize)g_altstack_buf,
               (unsigned long)(usize)(g_altstack_buf + sizeof(g_altstack_buf)));
        return -13;
    }
    return 0;
}

/* ---- 4. Per-thread TLS errno isolation (Phase 3 t1/gate) ---- */
typedef struct {
    int id;
    int err;
} errno_arg_t;

static void *errno_worker(void *arg) {
    errno_arg_t *ea = (errno_arg_t *)arg;
    for (int i = 0; i < 2500; i++) {
        errno = 0;
        if (ea->id == 0) {
            int rc = close(50000 + i);
            if (rc >= 0 || errno != EBADF) { ea->err = 10; return NULL; }
        } else if (ea->id == 1) {
            int rc = access("/no/such/errno/file", 0);
            if (rc != -1 || errno != ENOENT) { ea->err = 11; return NULL; }
        } else if (ea->id == 2) {
            struct stat st;
            int rc = stat("/no/such/errno/file", &st);
            if (rc != -1 || errno != ENOENT) { ea->err = 12; return NULL; }
        } else {
            int rc = chdir("/no/such/errno/dir");
            if (rc >= 0 || errno != ENOENT) { ea->err = 13; return NULL; }
        }
    }
    return NULL;
}

static int test_errno_isolation(void) {
    enum { NTH = 4 };
    pthread_t th[NTH];
    errno_arg_t args[NTH];
    for (int i = 0; i < NTH; i++) {
        args[i].id = i;
        args[i].err = 0;
        if (pthread_create(&th[i], NULL, errno_worker, &args[i]) != 0) {
            printf("P1_PROC_TEST FAIL errno pthread_create %d\n", i);
            return -1;
        }
    }
    for (int i = 0; i < NTH; i++) {
        pthread_join(th[i], NULL);
        if (args[i].err != 0) {
            printf("P1_PROC_TEST FAIL errno isolation thread=%d err=%d\n", i, args[i].err);
            return -1;
        }
    }
    /* Main thread errno slot must be unaffected by worker threads */
    errno = 0;
    if (close(60000) >= 0 || errno != EBADF) {
        printf("P1_PROC_TEST FAIL errno main slot=%d\n", errno);
        return -1;
    }
    return 0;
}

/* ---- 5. Hostile-pointer syscall fuzzing (Phase 3 t2/gate) ---- */
static int test_hostile_usercopy(void) {
    long rc;
    struct stat st;
    /* NULL / kernel / unmapped pointers must yield -EFAULT (-14), never fault */
    rc = (long)syscall2(SYS_OPEN, 0, 0);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile open null rc=%ld\n", rc); return -1; }
    rc = (long)syscall2(SYS_OPEN, 0xffff800000000000ULL, 0);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile open kern rc=%ld\n", rc); return -1; }
    rc = (long)syscall2(SYS_OPEN, 0x1000ULL, 0);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile open unmapped rc=%ld\n", rc); return -1; }
    rc = (long)syscall2(SYS_STAT, 0, (u64)(usize)&st);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile stat path rc=%ld\n", rc); return -1; }
    rc = (long)syscall2(SYS_STAT, (u64)(usize)"/etc/motd", 0);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile stat out rc=%ld\n", rc); return -1; }
    rc = (long)syscall1(SYS_CHDIR, 0);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile chdir rc=%ld\n", rc); return -1; }
    rc = (long)syscall2(SYS_GETCWD, 0, 64);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile getcwd rc=%ld\n", rc); return -1; }
    rc = (long)syscall3(SYS_WRITE_FD, 1, 0x1000ULL, 16);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile write rc=%ld\n", rc); return -1; }
    rc = (long)syscall3(SYS_READDIR, (u64)(usize)"/", 0, 0x1000ULL);
    if (rc >= 0) { printf("P1_PROC_TEST FAIL hostile readdir rc=%ld\n", rc); return -1; }
    rc = (long)syscall3(SYS_POLL, 0x1000ULL, 0xFFFFFFFFULL, 0);
    if (rc != -22 && rc != -14) {
        printf("P1_PROC_TEST FAIL hostile poll rc=%ld\n", rc);
        return -1;
    }
    rc = (long)syscall6(SYS_MMAP, 0, 0xFFFFFFFFFFFFF000ULL, 3, 0x22, (u64)-1, 0);
    if (rc != -1 && rc != -12 && rc != -22) {
        printf("P1_PROC_TEST FAIL hostile mmap rc=%ld\n", rc);
        return -1;
    }
    rc = (long)syscall2(SYS_SETRLIMIT, YAM_RLIMIT_NOFILE, 0x1000ULL);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile setrlimit rc=%ld\n", rc); return -1; }
    rc = (long)syscall2(SYS_GETRLIMIT, YAM_RLIMIT_NOFILE, 0x1000ULL);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile getrlimit rc=%ld\n", rc); return -1; }
    rc = (long)syscall1(SYS_UNLINK, 0);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile unlink rc=%ld\n", rc); return -1; }
    rc = (long)syscall3(SYS_OPENAT, (u64)-100, 0x1000ULL, 0);
    if (rc != -14) { printf("P1_PROC_TEST FAIL hostile openat rc=%ld\n", rc); return -1; }
    return 0;
}

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    if (test_exit_group() != 0) return 1;
    if (test_futex_and_robust() != 0) return 2;
    if (test_signals() != 0) return 3;
    if (test_errno_isolation() != 0) return 4;
    if (test_hostile_usercopy() != 0) return 5;
    printf("P1_PROC_TEST PASS\n");
    return 0;
}
