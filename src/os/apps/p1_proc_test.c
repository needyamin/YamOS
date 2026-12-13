#include "stdio.h"
#include "stdlib.h"
#include "pthread.h"
#include "signal.h"
#include "unistd.h"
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

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    if (test_exit_group() != 0) return 1;
    if (test_futex_and_robust() != 0) return 2;
    if (test_signals() != 0) return 3;
    printf("P1_PROC_TEST PASS\n");
    return 0;
}
