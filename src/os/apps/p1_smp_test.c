#include "stdio.h"
#include "stdlib.h"
#include "pthread.h"
#include "unistd.h"
#include "../libyam/syscall.h"

void _start(int argc, char **argv, char **envp);
int main(int argc, char **argv);

void _start(int argc, char **argv, char **envp) {
    (void)envp;
    exit(main(argc, argv));
}

typedef struct {
    int tid;
    volatile u64 sum;
    u64 wakeup_lat_ns;
} smp_work_t;

static volatile int g_go = 0;

static void *smp_worker(void *arg) {
    smp_work_t *w = (smp_work_t *)arg;
    while (!__atomic_load_n(&g_go, __ATOMIC_ACQUIRE)) {
        syscall6(SYS_FUTEX, (u64)(usize)&g_go, FUTEX_WAIT, 0, 0, 0, 0);
    }

    yam_timespec_t t0, t1;
    syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(usize)&t0);
    syscall1(SYS_SLEEPMS, 5);
    syscall2(SYS_CLOCK_GETTIME, YAM_CLOCK_MONOTONIC, (u64)(usize)&t1);

    u64 ns0 = (u64)t0.tv_sec * 1000000000ULL + (u64)t0.tv_nsec;
    u64 ns1 = (u64)t1.tv_sec * 1000000000ULL + (u64)t1.tv_nsec;
    w->wakeup_lat_ns = (ns1 > ns0) ? (ns1 - ns0) : 0;

    u64 acc = (u64)w->tid * 1315423911ULL;
    for (int i = 0; i < 4000; i++) {
        acc = (acc * 1664525ULL + 1013904223ULL) ^ (u64)i;
        if ((i & 1023) == 1023) syscall0(SYS_YIELD);
    }
    w->sum = acc;
    return (void *)(usize)(w->tid + 1);
}

int main(int argc, char **argv) {
    int target_threads = 64;
    if (argc > 1 && atoi(argv[1]) > 0) {
        target_threads = atoi(argv[1]);
    }
    if (target_threads > 2048) target_threads = 2048;

    yam_sched_info_t info0;
    if ((i64)syscall1(SYS_SCHED_INFO, (u64)(usize)&info0) < 0) {
        printf("P1_SMP_TEST FAIL SYS_SCHED_INFO\n");
        return 1;
    }

    printf("[P1_SMP] detected_cpus=%u schedulable_cpus=%u target_threads=%d\n",
           info0.detected_cpus, info0.schedulable_cpus, target_threads);

    if (info0.detected_cpus < 4 || info0.schedulable_cpus != info0.detected_cpus) {
        printf("P1_SMP_TEST FAIL cpu mismatch detected=%u schedulable=%u\n",
               info0.detected_cpus, info0.schedulable_cpus);
        return 2;
    }

    pthread_t *th = (pthread_t *)malloc((usize)target_threads * sizeof(pthread_t));
    smp_work_t *wk = (smp_work_t *)malloc((usize)target_threads * sizeof(smp_work_t));
    if (!th || !wk) {
        printf("P1_SMP_TEST FAIL OOM allocating arrays\n");
        return 3;
    }

    for (int i = 0; i < target_threads; i++) {
        wk[i].tid = i;
        wk[i].sum = 0;
        wk[i].wakeup_lat_ns = 0;
        if (pthread_create(&th[i], NULL, smp_worker, &wk[i]) != 0) {
            printf("P1_SMP_TEST FAIL pthread_create at %d\n", i);
            return 4;
        }
    }

    yam_sched_info_t info_mid;
    syscall1(SYS_SCHED_INFO, (u64)(usize)&info_mid);

    __atomic_store_n(&g_go, 1, __ATOMIC_RELEASE);
    syscall6(SYS_FUTEX, (u64)(usize)&g_go, FUTEX_WAKE, 0x7fffffff, 0, 0, 0);

    u64 max_lat_ns = 0;
    for (int i = 0; i < target_threads; i++) {
        void *rv = NULL;
        if (pthread_join(th[i], &rv) != 0 || (usize)rv != (usize)(i + 1) || wk[i].sum == 0) {
            printf("P1_SMP_TEST FAIL join/verify %d rv=%lu sum=%lu\n",
                   i, (unsigned long)(usize)rv, (unsigned long)wk[i].sum);
            return 5;
        }
        if (wk[i].wakeup_lat_ns > max_lat_ns) max_lat_ns = wk[i].wakeup_lat_ns;
    }

    /* Let deferred reaps drain cleanly. */
    syscall1(SYS_SLEEPMS, 50);
    for (int y = 0; y < 8; y++) syscall0(SYS_YIELD);

    yam_sched_info_t info1;
    syscall1(SYS_SCHED_INFO, (u64)(usize)&info1);

    u32 active_rqs = 0;
    u32 max_check = info1.schedulable_cpus > 16 ? 16 : info1.schedulable_cpus;
    for (u32 c = 0; c < max_check; c++) {
        if (info_mid.rq_load[c] > 0 || info_mid.rq_ready[c] > 0 || info1.rq_load[c] > 0) {
            active_rqs++;
        }
    }

    u64 d_created = info1.lifetime_tasks_created - info0.lifetime_tasks_created;
    u64 d_reaped  = info1.lifetime_tasks_reaped - info0.lifetime_tasks_reaped;
    u64 d_freed   = info1.lifetime_task_objects_freed - info0.lifetime_task_objects_freed;

    printf("[P1_SMP] active_rqs=%u mid_total_tasks=%u d_created=%lu d_reaped=%lu d_freed=%lu max_wake_ms=%lu\n",
           active_rqs, info_mid.total_tasks,
           (unsigned long)d_created, (unsigned long)d_reaped, (unsigned long)d_freed,
           (unsigned long)(max_lat_ns / 1000000ULL));

    free(th);
    free(wk);

    if (d_created < (u64)target_threads || d_created != d_reaped || d_created != d_freed) {
        printf("P1_SMP_TEST FAIL leak created=%lu reaped=%lu freed=%lu\n",
               (unsigned long)d_created, (unsigned long)d_reaped, (unsigned long)d_freed);
        return 6;
    }

    printf("P1_SMP_TEST PASS cpus=%u threads=%d\n", info1.schedulable_cpus, target_threads);
    return 0;
}
