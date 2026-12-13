#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "time.h"
#include "unistd.h"
#include "../libyam/syscall.h"

int main(int argc, char **argv, char **envp);

void _start(int argc, char **argv, char **envp) {
    int rc = main(argc, argv, envp);
    syscall1(SYS_EXIT, (u64)rc);
    for (;;) {
        syscall0(SYS_YIELD);
    }
}

static unsigned long ts_to_ns(const struct timespec *ts) {
    return (unsigned long)ts->tv_sec * 1000000000UL + (unsigned long)ts->tv_nsec;
}

static int run_drift_mode(unsigned long seconds) {
    struct timespec m0, r0, m1, r1;
    if (seconds == 0) seconds = 2;

    if (clock_gettime(CLOCK_MONOTONIC, &m0) != 0 ||
        clock_gettime(CLOCK_REALTIME, &r0) != 0) {
        printf("[CLOCK_TEST] FAIL clock_gettime start\n");
        return 1;
    }
    printf("CLOCK_MARK_START %lu %lu\n", ts_to_ns(&m0), ts_to_ns(&r0));

    sleep((unsigned int)seconds);

    if (clock_gettime(CLOCK_MONOTONIC, &m1) != 0 ||
        clock_gettime(CLOCK_REALTIME, &r1) != 0) {
        printf("[CLOCK_TEST] FAIL clock_gettime end\n");
        return 1;
    }
    printf("CLOCK_MARK_END %lu %lu\n", ts_to_ns(&m1), ts_to_ns(&r1));

    unsigned long dm = ts_to_ns(&m1) - ts_to_ns(&m0);
    unsigned long dr = ts_to_ns(&r1) - ts_to_ns(&r0);
    if (dm == 0 || dr == 0) {
        printf("[CLOCK_TEST] FAIL zero elapsed time\n");
        return 1;
    }
    printf("[CLOCK_TEST] DRIFT_PASS mono_ns=%lu real_ns=%lu\n", dm, dr);
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc >= 3 && strcmp(argv[1], "--drift") == 0) {
        long sec = atoi(argv[2]);
        return run_drift_mode(sec > 0 ? (unsigned long)sec : 2UL);
    }

    struct timespec res;
    if (clock_getres(CLOCK_MONOTONIC, &res) != 0 || res.tv_sec != 0 || res.tv_nsec > 100) {
        printf("[CLOCK_TEST] FAIL resolution=%ld.%09ld\n", (long)res.tv_sec, (long)res.tv_nsec);
        return 1;
    }

    struct timespec first, prev, cur;
    if (clock_gettime(CLOCK_MONOTONIC, &first) != 0) {
        printf("[CLOCK_TEST] FAIL initial CLOCK_MONOTONIC\n");
        return 1;
    }
    prev = first;

    unsigned long max_step = 0;
    unsigned long nonzero_steps = 0;
    for (int i = 0; i < 1000; i++) {
        if (clock_gettime(CLOCK_MONOTONIC, &cur) != 0) {
            printf("[CLOCK_TEST] FAIL CLOCK_MONOTONIC iter %d\n", i);
            return 1;
        }
        unsigned long t_prev = ts_to_ns(&prev);
        unsigned long t_cur  = ts_to_ns(&cur);
        if (t_cur < t_prev) {
            printf("[CLOCK_TEST] FAIL non-monotonic: %lu < %lu\n", t_cur, t_prev);
            return 1;
        }
        unsigned long dt = t_cur - t_prev;
        if (dt > 0) nonzero_steps++;
        if (dt > max_step) max_step = dt;
        prev = cur;
    }

    unsigned long total_ns = ts_to_ns(&prev) - ts_to_ns(&first);
    if (total_ns == 0) {
        printf("[CLOCK_TEST] FAIL monotonic clock stuck over 1000 reads\n");
        return 1;
    }

    struct timespec rt0, rt1;
    if (clock_gettime(CLOCK_REALTIME, &rt0) != 0 || rt0.tv_sec < 1700000000L) {
        printf("[CLOCK_TEST] FAIL invalid CLOCK_REALTIME sec=%ld\n", (long)rt0.tv_sec);
        return 1;
    }
    for (volatile int d = 0; d < 50000; d++) {}
    if (clock_gettime(CLOCK_REALTIME, &rt1) != 0 || ts_to_ns(&rt1) < ts_to_ns(&rt0)) {
        printf("[CLOCK_TEST] FAIL CLOCK_REALTIME regressed\n");
        return 1;
    }

    printf("[CLOCK_TEST] 1k_total=%luns nonzero=%lu max_step=%luns epoch=%ld\n",
           total_ns, nonzero_steps, max_step, (long)rt1.tv_sec);
    printf("[CLOCK_TEST] PASS\n");
    return 0;
}
