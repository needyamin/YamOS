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

#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define MAP_PRIVATE 0x02
#define PAGE_SZ     4096ULL

typedef struct {
    int tid;
    int ops;
    int err;
} tlb_arg_t;

static void *tlb_worker(void *arg) {
    tlb_arg_t *ta = (tlb_arg_t *)arg;
    u64 pat0 = 0xCAFEBABE00000000ULL | (u64)ta->tid;

    for (int i = 0; i < ta->ops; i++) {
        i64 addr = (i64)syscall6(SYS_MMAP, 0, PAGE_SZ * 2,
                                 PROT_READ | PROT_WRITE, MAP_PRIVATE, (u64)-1, 0);
        if (addr == -1 || addr == 0) {
            ta->err = 1;
            return (void *)1;
        }
        volatile u64 *p0 = (volatile u64 *)(usize)addr;
        volatile u64 *p1 = (volatile u64 *)(usize)(addr + PAGE_SZ);
        u64 val = pat0 + (u64)i;
        *p0 = val;
        *p1 = val ^ 0x5555555555555555ULL;

        if ((i64)syscall3(SYS_MPROTECT, (u64)addr, PAGE_SZ, PROT_READ) < 0) {
            syscall2(SYS_MUNMAP, (u64)addr, PAGE_SZ * 2);
            ta->err = 2;
            return (void *)2;
        }
        /* Second page must still be writable after VMA split mprotect on first page. */
        *p1 = val ^ 0xAAAAAAAAAAAAAAAALL;
        if (*p0 != val || *p1 != (val ^ 0xAAAAAAAAAAAAAAAALL)) {
            syscall2(SYS_MUNMAP, (u64)addr, PAGE_SZ * 2);
            ta->err = 3;
            return (void *)3;
        }
        if ((i64)syscall2(SYS_MUNMAP, (u64)addr, PAGE_SZ * 2) < 0) {
            ta->err = 4;
            return (void *)4;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    int total_ops = 100000;
    if (argc > 1 && atoi(argv[1]) > 0) total_ops = atoi(argv[1]);

    enum { NTHREADS = 8 };
    int ops_per_thread = (total_ops + NTHREADS - 1) / NTHREADS;

    pthread_t th[NTHREADS];
    tlb_arg_t args[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) {
        args[i].tid = i;
        args[i].ops = ops_per_thread;
        args[i].err = 0;
        if (pthread_create(&th[i], NULL, tlb_worker, &args[i]) != 0) {
            printf("P1_TLB_TEST FAIL pthread_create %d\n", i);
            return 1;
        }
    }

    /* Concurrent CoW-fork page verification across active shootdowns */
    volatile u64 *cow_buf = (volatile u64 *)(usize)syscall6(
        SYS_MMAP, 0, PAGE_SZ * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE, (u64)-1, 0);
    if ((i64)(usize)cow_buf == -1 || !cow_buf) {
        printf("P1_TLB_TEST FAIL cow mmap\n");
        return 2;
    }
    for (int c = 0; c < 64; c++) {
        cow_buf[0] = 0x1122334455667700ULL + (u64)c;
        pid_t p = fork();
        if (p < 0) {
            printf("P1_TLB_TEST FAIL fork %d\n", c);
            return 3;
        }
        if (p == 0) {
            if (cow_buf[0] != (0x1122334455667700ULL + (u64)c)) _exit(1);
            cow_buf[0] = 0xDEAD000000000000ULL + (u64)c;
            if (cow_buf[0] != (0xDEAD000000000000ULL + (u64)c)) _exit(2);
            _exit(0);
        }
        int st = 0;
        if (waitpid(p, &st, 0) != p || ((st >> 8) & 0xFF) != 0) {
            printf("P1_TLB_TEST FAIL cow child st=0x%x\n", st);
            return 4;
        }
        if (cow_buf[0] != (0x1122334455667700ULL + (u64)c)) {
            printf("P1_TLB_TEST FAIL parent CoW corrupted val=0x%lx\n",
                   (unsigned long)cow_buf[0]);
            return 5;
        }
    }
    syscall2(SYS_MUNMAP, (u64)(usize)cow_buf, PAGE_SZ * 4);

    for (int i = 0; i < NTHREADS; i++) {
        void *rv = NULL;
        if (pthread_join(th[i], &rv) != 0 || rv != NULL || args[i].err != 0) {
            printf("P1_TLB_TEST FAIL worker %d err=%d\n", i, args[i].err);
            return 6;
        }
    }

    printf("P1_TLB_TEST PASS ops=%d cows=64\n", ops_per_thread * NTHREADS);
    return 0;
}
