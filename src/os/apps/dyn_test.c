#include "stdio.h"
#include "stdlib.h"
#include "stdint.h"
#include "pthread.h"
#include "dlfcn.h"
#include "../libyam/syscall.h"

extern int yamtest_init_count(void);
extern int yamtest_add(int a, int b);
extern int yamtest_tls_step(int tid, int iters);

static int g_main_init_runs = 0;
__thread int g_main_tls = 0x5678;
__thread uint64_t g_main_tls_zero = 0;

typedef int (*plug_fn_t)(int);
static plug_fn_t g_plug_fn = NULL;

__attribute__((constructor))
static void dyn_test_ctor(void) {
    g_main_init_runs++;
}

static void *tls_worker(void *arg) {
    int tid = (int)(uintptr_t)arg;
    if (g_main_tls != 0x5678 || g_main_tls_zero != 0) {
        return (void *)(uintptr_t)1;
    }
    g_main_tls = 0x9000 + tid;
    g_main_tls_zero = (uint64_t)tid * 17ULL + 11ULL;

    for (int i = 0; i < 200; i++) {
        g_main_tls += 2;
        g_main_tls_zero += 5ULL;
        if ((i & 31) == 0) syscall0(SYS_YIELD);
    }
    if (g_main_tls != (0x9000 + tid + 400) ||
        g_main_tls_zero != ((uint64_t)tid * 17ULL + 11ULL + 1000ULL)) {
        return (void *)(uintptr_t)2;
    }

    if (yamtest_tls_step(tid, 200) != 0) {
        return (void *)(uintptr_t)3;
    }
    return (void *)(uintptr_t)(100 + tid);
}

static void *plug_worker(void *arg) {
    int tid = (int)(uintptr_t)arg;
    int r = g_plug_fn(tid + 10);
    /* Each new thread must see g_plug_tls initialized to 77 via __tls_get_addr */
    if (r != (77 + tid + 10)) {
        return (void *)(uintptr_t)0xdeadULL;
    }
    return (void *)(uintptr_t)r;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    if (yamtest_init_count() != 1 || g_main_init_runs != 1) {
        printf("DYN_TEST FAIL init_array lib=%d main=%d\n",
               yamtest_init_count(), g_main_init_runs);
        return 1;
    }
    if (yamtest_add(19, 23) != 42) {
        printf("DYN_TEST FAIL yamtest_add\n");
        return 2;
    }

    enum { NTHREADS = 8 };
    pthread_t th[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        if (pthread_create(&th[i], NULL, tls_worker, (void *)(uintptr_t)(i + 1)) != 0) {
            printf("DYN_TEST FAIL pthread_create %d\n", i);
            return 3;
        }
    }
    for (int i = 0; i < NTHREADS; i++) {
        void *rv = NULL;
        if (pthread_join(th[i], &rv) != 0 || (uintptr_t)rv != (uintptr_t)(101 + i)) {
            printf("DYN_TEST FAIL tls_worker %d rv=%lu\n", i, (unsigned long)(uintptr_t)rv);
            return 4;
        }
    }

    if (g_main_tls != 0x5678 || g_main_tls_zero != 0 || yamtest_tls_step(99, 20) != 0) {
        printf("DYN_TEST FAIL main thread TLS corrupted main=0x%x\n", g_main_tls);
        return 5;
    }

    void *h = dlopen("/lib/libyamplug.so", RTLD_NOW);
    if (!h) {
        printf("DYN_TEST FAIL dlopen libyamplug: %s\n", dlerror() ? dlerror() : "null");
        return 6;
    }
    g_plug_fn = (plug_fn_t)dlsym(h, "plug_compute");
    if (!g_plug_fn || g_plug_fn(5) != 82 || g_plug_fn(3) != 85) {
        printf("DYN_TEST FAIL dlsym/plug_compute\n");
        return 7;
    }

    pthread_t pt;
    void *prv = NULL;
    if (pthread_create(&pt, NULL, plug_worker, (void *)(uintptr_t)4) != 0 ||
        pthread_join(pt, &prv) != 0 || (uintptr_t)prv != 91) {
        printf("DYN_TEST FAIL dlopen TLS on spawned thread rv=%lu\n",
               (unsigned long)(uintptr_t)prv);
        return 8;
    }

    if (dlclose(h) != 0) {
        printf("DYN_TEST FAIL dlclose\n");
        return 9;
    }
    void *bad = dlopen("/lib/no-such-plugin.so", RTLD_NOW);
    if (bad != NULL || dlerror() == NULL) {
        printf("DYN_TEST FAIL missing dlopen error handling\n");
        return 10;
    }

    printf("DYN_TEST PASS\n");
    return 0;
}
