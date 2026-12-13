#include <stdint.h>
#include "../libyam/syscall.h"

static int g_init_runs = 0;
static volatile int g_fini_runs = 0;

__thread int g_lib_tls_val = 0x1234;
__thread uint64_t g_lib_tls_zero = 0;

__attribute__((constructor))
static void libyamtest_init(void) {
    g_init_runs++;
}

__attribute__((destructor))
static void libyamtest_fini(void) {
    g_fini_runs++;
}

int yamtest_init_count(void) {
    return g_init_runs;
}

int yamtest_add(int a, int b) {
    return a + b;
}

int yamtest_tls_step(int tid, int iters) {
    if (g_lib_tls_val != 0x1234 || g_lib_tls_zero != 0) {
        return -1;
    }
    g_lib_tls_val = 0x2000 + tid;
    g_lib_tls_zero = (uint64_t)tid * 1000ULL + 7ULL;
    for (int i = 0; i < iters; i++) {
        g_lib_tls_val += 1;
        g_lib_tls_zero += 3ULL;
        if ((i & 31) == 0) syscall0(SYS_YIELD);
    }
    int expect_val = 0x2000 + tid + iters;
    uint64_t expect_zero = (uint64_t)tid * 1000ULL + 7ULL + (uint64_t)iters * 3ULL;
    if (g_lib_tls_val != expect_val || g_lib_tls_zero != expect_zero) {
        return -2;
    }
    return 0;
}
