#include "stdio.h"
#include "stdlib.h"
#include "string.h"
#include "pthread.h"
#include "unistd.h"
#include "../libyam/syscall.h"
#include <stdint.h>

#define NUM_THREADS 8
#define ITERS       2500

int main(void);

void _start(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    exit(main());
}

static int cpu_has_avx2(void) {
    unsigned int eax, ebx, ecx, edx;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0), "c"(0));
    if (eax < 7) return 0;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(7), "c"(0));
    int has_avx2 = (ebx >> 5) & 1;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    int has_osxsave = (ecx >> 27) & 1;
    if (!has_avx2 || !has_osxsave) return 0;
    unsigned int xcr0_lo = 0, xcr0_hi = 0;
    __asm__ volatile("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    return (xcr0_lo & 0x7u) == 0x7u;
}

typedef struct {
    long tid;
    int  use_avx;
    long corruptions;
} xsave_worker_arg_t;

static void __attribute__((target("avx2"), noinline))
avx2_run_worker(xsave_worker_arg_t *w, const uint64_t *vec_in, uint64_t *vec_out) {
    for (int iter = 0; iter < ITERS; iter++) {
        __asm__ volatile(
            "vmovdqa (%0), %%ymm0\n\t"
            "vmovdqa %%ymm0, %%ymm1\n\t"
            "vmovdqa %%ymm0, %%ymm7\n\t"
            "vmovdqa %%ymm0, %%ymm15\n\t"
            : : "r"(vec_in) : "ymm0", "ymm1", "ymm7", "ymm15", "memory");
        if ((iter & 3) == 0) syscall0(SYS_YIELD);
        __asm__ volatile(
            "vmovdqa %%ymm15, (%0)\n\t"
            "vzeroupper\n\t"
            : : "r"(vec_out) : "memory", "ymm0", "ymm1", "ymm7", "ymm15");
        for (int k = 0; k < 4; k++) {
            if (vec_out[k] != vec_in[k]) w->corruptions++;
        }
    }
}

static void __attribute__((noinline))
sse2_run_worker(xsave_worker_arg_t *w, const uint64_t *vec_in, uint64_t *vec_out) {
    for (int iter = 0; iter < ITERS; iter++) {
        __asm__ volatile(
            "movdqa (%0), %%xmm0\n\t"
            "movdqa %%xmm0, %%xmm1\n\t"
            "movdqa %%xmm0, %%xmm7\n\t"
            "movdqa %%xmm0, %%xmm15\n\t"
            : : "r"(vec_in) : "xmm0", "xmm1", "xmm7", "xmm15", "memory");
        if ((iter & 3) == 0) syscall0(SYS_YIELD);
        __asm__ volatile(
            "movdqa %%xmm15, (%0)\n\t"
            : : "r"(vec_out) : "memory", "xmm0", "xmm1", "xmm7", "xmm15");
        for (int k = 0; k < 2; k++) {
            if (vec_out[k] != vec_in[k]) w->corruptions++;
        }
    }
}

static void *sse_avx_worker(void *arg) {
    xsave_worker_arg_t *w = (xsave_worker_arg_t *)arg;
    uint64_t seed = 0x9E3779B97F4A7C15ULL * (uint64_t)(w->tid + 1);
    uint64_t __attribute__((aligned(32))) vec_in[4] = {
        seed ^ 0x1111111111111111ULL,
        seed ^ 0x2222222222222222ULL,
        seed ^ 0x3333333333333333ULL,
        seed ^ 0x4444444444444444ULL
    };
    uint64_t __attribute__((aligned(32))) vec_out[4] = {0, 0, 0, 0};

    if (w->use_avx) {
        avx2_run_worker(w, vec_in, vec_out);
    } else {
        sse2_run_worker(w, vec_in, vec_out);
    }
    return (void *)w->corruptions;
}

int main(void) {
    int avx = cpu_has_avx2();
    pthread_t th[NUM_THREADS];
    xsave_worker_arg_t args[NUM_THREADS];

    for (long i = 0; i < NUM_THREADS; i++) {
        args[i].tid = i;
        args[i].use_avx = avx;
        args[i].corruptions = 0;
        if (pthread_create(&th[i], NULL, sse_avx_worker, &args[i]) != 0) {
            printf("P2_XSAVE FAIL pthread_create %ld\n", i);
            return 1;
        }
    }

    long total_err = 0;
    for (long i = 0; i < NUM_THREADS; i++) {
        void *ret = NULL;
        pthread_join(th[i], &ret);
        total_err += args[i].corruptions;
    }

    if (total_err != 0) {
        printf("P2_XSAVE FAIL corruptions=%ld avx2=%d\n", total_err, avx);
        return 2;
    }
    printf("P2_XSAVE PASS threads=%d iters=%d avx2=%d corruptions=0\n",
           NUM_THREADS, ITERS, avx);
    return 0;
}
